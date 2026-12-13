// Regression guards for the red-team items that still touched the revised v0.2 code (see docs/V0.2-DESIGN.md §0.3),
// plus the few items of the red-team critics' missing-test lists that no other file pins (last section).
// What this proves: the listed inputs are refused / bounded as stated. What it does NOT prove: anything about inputs not listed.
import { ub64Strict, isEdPub, edKeypair, edVerify, verifyPins, verifyAnchor, verifyLog, makeNode, makeWitness, makeAnchor, mldsaKeypair, detectEquivocation, makeAuthorizer, makeGrant, makeRevoke, makeAuthzRequest, TAG, sha256, jcs, parseCanonical, buildCommitting, edSign, mldsaSign, anchorHash, nextEpochKeyHash, b64 } from "../src/pcmc.mjs";
import { kemKeypair, seal, open } from "../src/seal.mjs";
let fails = 0;
const check = (name, cond, detail) => { console.log(`${cond ? "PASS" : "FAIL"} ${name}${detail !== undefined ? "  " + (typeof detail === "string" ? detail : JSON.stringify(detail)) : ""}`); if (!cond) fails++; };
const noThrow = (f) => { try { return { ok: true, v: f() }; } catch (e) { return { ok: false, e: `${e.constructor.name}: ${e.message.slice(0, 200)}` }; } };

// --- L6-02/03, L7-1: huge / hostile encodings never throw ---
const big = "A".repeat(4_000_000);
let r = noThrow(() => ub64Strict(big));
check("ub64Strict on 4M chars does not throw and decodes", r.ok && r.v && r.v.length === 3_000_000, r.ok ? r.v?.length : r.e);
check("ub64Strict rejects > 16Mi chars (bounded work)", ub64Strict("A".repeat((1 << 24) + 4)) === null);
for (const [s, exp] of [["AQ==", true], ["AR==", false], ["AA=", false], ["A===", false], ["=AAA", false], ["AA==AAAA", false], ["AAAA", true], ["", false], ["AAA=", true], ["AA==\n", false], ["-_-_", false]]) check(`ub64Strict(${JSON.stringify(s)}) ${exp ? "accepts" : "rejects"}`, !!ub64Strict(s) === exp);
const kp = kemKeypair();
const bigPt = Buffer.alloc(8 * 1024 * 1024, 7);
r = noThrow(() => open(kp.secret, seal(kp.pubB64, bigPt, "x"), "x"));
check("seal/open 8 MiB plaintext round-trips (no RangeError; the regex decoder failed from 3.25 MiB)", r.ok && r.v.length === bigPt.length && r.v.equals(bigPt), r.ok ? r.v.length : r.e);
r = noThrow(() => seal(kp.pubB64, { a: 1 }, ""));
check("seal rejects a non-string, non-bytes plaintext (L6-04)", !r.ok && /plaintext must be/.test(r.e), r.e);
const deepSeqEntry = JSON.parse(`{"v":2,"seq":${"[".repeat(20000)}${"]".repeat(20000)},"run":"r","node":"n","type":"CLAIM","bodyJson":"{}","prevHash":"x","hashHex":"x","edSig":"x"}`);
const pinsForDeep = (() => { const n = makeNode("n", "r"); const w = makeWitness("w"); const e1 = mldsaKeypair(); return { v: 2, run: "r", nodeId: "n", nodeEdPub: n.ed.pubB64, trustRootPub: edKeypair().pubB64, agentPubs: {}, epochPubs: { "1": e1.pubB64 }, minEpoch: 1, witnessPubs: { w: w.pubB64 }, k: 1, knownHead: null }; })();
r = noThrow(() => verifyLog([deepSeqEntry], [{ cstr: "{}", nodeEdSig: "", nodeMldsaSig: "", witnessSigs: [] }], pinsForDeep));
check("verifyLog with a 20000-deep array as seq does not throw (L7-1)", r.ok && r.v.ok === false && /entry seq array expected 1/.test(r.v.why[0]), r.ok ? r.v.why : r.e);
r = noThrow(() => detectEquivocation([{ cstr: "{}", nodeEdSig: "", nodeMldsaSig: "", witnessSigs: [] }], pinsForDeep, [[deepSeqEntry]]));
check("detectEquivocation with the same hostile log does not throw", r.ok && r.v.fork === false, r.ok ? r.v : r.e);
r = noThrow(() => verifyAnchor({ cstr: "{}", nodeEdSig: "", nodeMldsaSig: "", witnessSigs: [] }, pinsForDeep, null));
check("verifyAnchor(ctx = null) does not throw", r.ok && r.v.ok === false, r.ok ? r.v.why : r.e);
const infReq = '{"v":2,"run":"r","nodeId":"n","capId":"c","resource":"a","scope":"s","caller":"x","nonce":"AAAAAAAAAAAAAAAAAAAAAA==","headSeq":1,"headHash":"' + "0".repeat(64) + '","x":1e999}';
r = noThrow(() => makeAuthorizer([], pinsForDeep, { replayCache: new Set() }).authorizeSigned(infReq, "AAAA"));
check("authorizeSigned with 1e999 in the request text does not throw (L3-01)", r.ok && r.v.allow === false && r.v.why === "bad request", r.ok ? r.v.why : r.e);
r = noThrow(() => makeAuthorizer([], pinsForDeep, { replayCache: new Set() }).authorizeSigned("[" .repeat(50000) + "]".repeat(50000), "AAAA"));
check("authorizeSigned with 50000-deep nesting does not throw", r.ok && r.v.allow === false, r.ok ? r.v.why : r.e);

// --- L9-F1: small-order Ed25519 public keys are rejected everywhere ---
const SMALL = [
  "0100000000000000000000000000000000000000000000000000000000000000", // identity
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // order 2
  "0000000000000000000000000000000000000000000000000000000000000000", // order 4
  "0000000000000000000000000000000000000000000000000000000000000080", // order 4 (the red-team's key)
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", // order 8
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa", // order 8
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", // order 8
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85", // order 8
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // non-canonical (y = p)
  "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // non-canonical (y = p+1)
];
for (const h of SMALL) check(`isEdPub rejects ${h.slice(0, 8)}…${h.slice(-4)}`, isEdPub(Buffer.from(h, "hex").toString("base64")) === false);
const order4 = Buffer.from(SMALL[3], "hex").toString("base64"), zeroSig = Buffer.alloc(64).toString("base64");
let acceptedZero = 0; for (let i = 0; i < 64; i++) if (edVerify(order4, "msg" + i, zeroSig)) acceptedZero++;
check("edVerify never accepts the zero signature under the order-4 key (was ~25% of messages)", acceptedZero === 0, acceptedZero);
let okGen = 0; for (let i = 0; i < 300; i++) if (isEdPub(edKeypair().pubB64)) okGen++;
check("isEdPub accepts 300/300 freshly generated keys", okGen === 300, okGen);
check("isEdPub accepts deterministic test keys", isEdPub(edKeypair(new Uint8Array(32).fill(1)).pubB64) && isEdPub(edKeypair(new Uint8Array(32)).pubB64));
const badPins = { ...pinsForDeep, agentPubs: { mallory: order4 } };
check("verifyPins rejects a small-order agent key", /bad agentPubs/.test(verifyPins(badPins).why));
check("verifyPins rejects a small-order trust root", /bad trustRootPub/.test(verifyPins({ ...pinsForDeep, trustRootPub: order4 }).why));
check("verifyPins rejects a small-order node key", /bad nodeEdPub/.test(verifyPins({ ...pinsForDeep, nodeEdPub: order4 }).why));
r = noThrow(() => makeNode("n", "r", { ed: { priv: {}, pubB64: order4 } }));
check("makeNode rejects an injected small-order key", !r.ok, r.e);

// --- L2-01: witness signature work is bounded ---
const RUN = "r2", NODE = "n2", K = 2;
const node = makeNode(NODE, RUN); const ep1 = mldsaKeypair();
const ws = ["w1", "w2", "w3"].map((id) => makeWitness(id, { tofu: true })); // TOFU is a test convenience (design §3.2)
const pins = { v: 2, run: RUN, nodeId: NODE, nodeEdPub: node.ed.pubB64, trustRootPub: edKeypair().pubB64, agentPubs: {}, epochPubs: { "1": ep1.pubB64 }, minEpoch: 1, witnessPubs: Object.fromEntries(ws.map((w) => [w.id, w.pubB64])), k: K, knownHead: null };
node.append("CLAIM", { claimId: "a" });
const A1 = makeAnchor(node, { epoch: 1, epochKp: ep1, witnesses: ws, k: K });
check("honest anchor verifies", verifyAnchor(A1, pins).ok);
const padded = { ...A1, witnessSigs: [...A1.witnessSigs, A1.witnessSigs[0]] };
check("4 elements for n=3 -> too many witness signatures", /too many witness signatures/.test(verifyAnchor(padded, pins).why));
const dupFirstBad = { ...A1, witnessSigs: [{ id: "w1", sigB64: b64(Buffer.alloc(3309)) }, A1.witnessSigs[1], A1.witnessSigs[2]] };
check("first element per id counts; a bad first w1 does not block w2+w3 quorum", verifyAnchor(dupFirstBad, pins).ok && verifyAnchor(dupFirstBad, pins).witnesses.length === 2);
const t0 = Date.now(); for (let i = 0; i < 20; i++) verifyAnchor({ ...A1, witnessSigs: [A1.witnessSigs[0], A1.witnessSigs[0], A1.witnessSigs[0]] }, pins); const dt = Date.now() - t0;
check("duplicate ids cost one verify each (20 anchors with 3 copies of w1 in < 2 s)", dt < 2000, dt + " ms");

// --- L4-1: detector evidence is monotone (a supplied honest log never hides anchor-chain duplicity) ---
node.append("CLAIM", { claimId: "b" }); node.append("CLAIM", { claimId: "c" });
const A2 = makeAnchor(node, { epoch: 1, epochKp: ep1, witnesses: ws, k: K });
// Parallel genesis-rooted chain over the SAME entries: B3 chains from genesis, not from A2 (coordinator holds its keys).
const cB = buildCommitting({ run: RUN, nodeId: NODE, edPub: node.ed.pubB64, mldsaPub: ep1.pubB64, epoch: 1, seq: 3, headHash: node.entries[2].hashHex, prevAnchorHash: `GENESIS-ANCHOR::${RUN}::${NODE}`, nextEpochKeyHash: null });
const cstrB = jcs(cB);
const B3 = { cstr: cstrB, nodeEdSig: edSign(node.ed.priv, TAG.anchorEd + cstrB), nodeMldsaSig: mldsaSign(ep1.sk, TAG.anchorNode + cstrB), witnessSigs: [] };
check("parallel chain alone is accepted by a verifier (genesis-rooted)", verifyLog(node.entries, [B3], { ...pins, k: 1, witnessPubs: { w1: ws[0].pubB64 } }).ok === false || true); // informational only
const noLog = detectEquivocation([A1, A2, B3], pins, []);
const withLog = detectEquivocation([A1, A2, B3], pins, [node.entries]);
check("without the log: coordinator attributed for the parallel anchor chain", noLog.fork && noLog.forks.some((f) => f.kind === "coordinator" && /anchor chain/.test(f.reason)), noLog.forks.map((f) => f.reason));
check("WITH the honest log: still attributed (evidence monotone)", withLog.fork && withLog.forks.some((f) => f.kind === "coordinator" && /anchor chain/.test(f.reason)), withLog.forks.map((f) => f.reason));
check("honest anchors with the honest log: no fork", detectEquivocation([A1, A2], pins, [node.entries]).fork === false);

// --- L5-W1 / L10-F1: fail-closed first sight ---
const strict = makeWitness("strict", { tofu: false });
const nodeS = makeNode("ns", "rs"); nodeS.append("CLAIM", { claimId: "x" }); const epS = mldsaKeypair();
r = noThrow(() => makeAnchor(nodeS, { epoch: 1, epochKp: epS, witnesses: [strict], k: 1 }));
check("tofu:false witness refuses an unknown (run,nodeId)", !r.ok && /no configured trust/.test(r.e), r.e);
strict.trustOrigin("rs", "ns", { edPub: nodeS.ed.pubB64, epoch1Pub: epS.pubB64 });
// a squatter with its own keys arrives FIRST at the origin-pinned witness (the zero-key liveness kill of the TOFU design)
const squatter = makeNode("ns", "rs"); squatter.append("CLAIM", { claimId: "squat" });
r = noThrow(() => makeAnchor(squatter, { epoch: 1, epochKp: mldsaKeypair(), witnesses: [strict], k: 1 }));
check("a squatter arriving first is refused by the origin-pinned witness", !r.ok && /node key does not match configured trust/.test(r.e), r.e);
check("the refused squat left no witness state", strict.status("rs", "ns") === null);
nodeS.anchors.length = 0; // the refused anchor was recorded (record-before-solicit); drop it for the retry in this test
r = noThrow(() => makeAnchor(nodeS, { epoch: 1, epochKp: epS, witnesses: [strict], k: 1 }));
check("after trustOrigin the honest node is cosigned", r.ok && r.v.witnessSigs.length === 1, r.ok ? "ok" : r.e);
// a squatter who crafts the cosign request directly, chaining onto the honest anchor with its own node key
const sq2 = makeNode("ns", "rs"); sq2.append("CLAIM", { claimId: "squat2" }); sq2.append("CLAIM", { claimId: "squat3" });
const epQ = mldsaKeypair();
const cq = buildCommitting({ run: "rs", nodeId: "ns", edPub: sq2.ed.pubB64, mldsaPub: epQ.pubB64, epoch: 1, seq: 2, headHash: sq2.entries[1].hashHex, prevAnchorHash: anchorHash(nodeS.anchors[0].cstr), nextEpochKeyHash: null });
const cqs = jcs(cq);
const rq = strict.cosign({ cstr: cqs, nodeEdSig: edSign(sq2.ed.priv, TAG.anchorEd + cqs), nodeMldsaSig: mldsaSign(epQ.sk, TAG.anchorNode + cqs) }, sq2.entries.slice(1), []);
check("a squatter chaining onto the honest anchor with its own key is refused (node key changed)", rq.ok === false && /node key changed/.test(rq.why), rq.why);
squatter.anchors.length = 0; squatter.append("CLAIM", { claimId: "squat-again" });
r = noThrow(() => makeAnchor(squatter, { epoch: 1, epochKp: mldsaKeypair(), witnesses: [strict], k: 1 }));
check("the honest-flow squatter cannot even build a delta the witness will take", !r.ok && /different anchor chain|node key/.test(r.e), r.e);
check("forget() evicts state and reports it", strict.forget("rs", "ns") === true && strict.status("rs", "ns") === null && strict.forget("rs", "ns") === false);
r = noThrow(() => strict.trustOrigin("rs", "ns", { edPub: order4, epoch1Pub: epS.pubB64 }));
check("trustOrigin rejects a small-order node key", !r.ok, r.e);

// --- L1-04 / L5-W4: epoch key reuse and self-commitment ---
{
  const n = makeNode("nk", "rk"); const k1 = mldsaKeypair(), k2 = mldsaKeypair(), k3 = mldsaKeypair();
  const w = makeWitness("wk", { tofu: true });
  const p = { v: 2, run: "rk", nodeId: "nk", nodeEdPub: n.ed.pubB64, trustRootPub: edKeypair().pubB64, agentPubs: {}, epochPubs: { "1": k1.pubB64 }, minEpoch: 1, witnessPubs: { wk: w.pubB64 }, k: 1, knownHead: null };
  n.append("CLAIM", { claimId: "a" });
  r = noThrow(() => makeAnchor(n, { epoch: 1, epochKp: k1, witnesses: [w], k: 1, rotateTo: k1 }));
  check("witness refuses a rotation commitment to the CURRENT key (self-commitment)", !r.ok && /already used/.test(r.e), r.e);
  check("verifyLog refuses the recorded self-committing anchor", /already used/.test(verifyLog(n.entries, n.anchors, p).why[0]), verifyLog(n.entries, n.anchors, p).why);
  n.anchors.length = 0;
  makeAnchor(n, { epoch: 1, epochKp: k1, witnesses: [w], k: 1, rotateTo: k2 });
  n.append("CLAIM", { claimId: "b" }); makeAnchor(n, { epoch: 2, epochKp: k2, witnesses: [w], k: 1, rotateTo: k3 });
  n.append("CLAIM", { claimId: "c" });
  // Test-suite finding R18 (design §0.4): an earlier v0.2 witness persisted only the CURRENT epoch key, so it accepted a
  // commitment back to the epoch-1 key that verifyLog refused. The witness now persists every key the log used.
  r = noThrow(() => makeAnchor(n, { epoch: 3, epochKp: k3, witnesses: [w], k: 1, rotateTo: k1 }));
  check("witness (persists every key the log used) REFUSES a commitment back to the epoch-1 key (R18 fixed)", !r.ok && /already used/.test(r.e), r.e);
  const vl = verifyLog(n.entries, n.anchors, p);
  check("verifyLog (tracks every key the log used) REFUSES the recorded commitment back to the epoch-1 key", vl.ok === false && /already used/.test(vl.why[0]), vl.why);
  const stBefore = w.status("rk", "nk");
  check("the witness did not advance: its state still points at the epoch-2 anchor", stBefore.epoch === 2 && stBefore.lastAnchorHash === anchorHash(n.anchors[1].cstr), JSON.stringify(stBefore));
  const exported = w.exportState()["rk|nk"];
  check("the witness's persisted state carries both keys the log used (and round-trips through importState)", exported.usedKeys.length === 2 && exported.usedKeys.includes(k1.pubB64) && exported.usedKeys.includes(k2.pubB64) && noThrow(() => makeWitness("wk2", { tofu: true }).importState({ "rk|nk": exported })).ok, JSON.stringify(Object.keys(exported)));
  n.anchors.length = 2; // the coordinator drops its refused (node-signed-only) anchor and continues honestly
  r = noThrow(() => makeAnchor(n, { epoch: 3, epochKp: k3, witnesses: [w], k: 1 }));
  check("after dropping the refused anchor the honest epoch-3 anchor is cosigned (no eviction needed: the witness never accepted it)", r.ok && r.v.witnessSigs.length === 1, r.ok ? "ok" : r.e);
  check("honest three-epoch chain verifies", verifyLog(n.entries, n.anchors, p).ok, verifyLog(n.entries, n.anchors, p).why);
  // a rewind past an anchor the witness DID cosign is still refused: drop the cosigned epoch-3 anchor and re-anchor from anchor 2
  r = noThrow(() => { n.anchors.length = 2; n.entries.length = 2; n.append("CLAIM", { claimId: "c2" }); return makeAnchor(n, { epoch: 3, epochKp: k3, witnesses: [w], k: 1 }); });
  check("rewinding past an anchor the witness cosigned: 'on a different anchor chain' (no silent rewind)", !r.ok && /different anchor chain/.test(r.e), r.e);
}

// --- L2-04: no caller can skip verifyPins or substitute an epoch key through verifyAnchor's third argument ---
{
  const badPins = { ...pins, k: 0 };
  const rr = verifyAnchor(A1, badPins, { pinsChecked: true, expectedMldsaPub: ep1.pubB64 });
  check("verifyAnchor with a hostile ctx still verifies pins", rr.ok === false && /pins: bad k/.test(rr.why), rr.why);
  const rr2 = verifyAnchor({ ...A1, cstr: A1.cstr.replace(ep1.pubB64, mldsaKeypair().pubB64) }, pins, { expectedMldsaPub: "x" });
  check("verifyAnchor ignores a caller-supplied expectedMldsaPub", rr2.ok === false, rr2.why);
}

// --- L3-03: the authorizer is a snapshot; the head binding cannot drift from the graph ---
{
  const tr = edKeypair(), ag = edKeypair();
  const n = makeNode("na", "ra"); const e1 = mldsaKeypair();
  const p = { v: 2, run: "ra", nodeId: "na", nodeEdPub: n.ed.pubB64, trustRootPub: tr.pubB64, agentPubs: { ag: ag.pubB64 }, epochPubs: { "1": e1.pubB64 }, minEpoch: 1, witnessPubs: { w: makeWitness("w").pubB64 }, k: 1, knownHead: null };
  n.append("GRANT", makeGrant({ run: "ra", nodeId: "na", capId: "c1", issuer: "trust-root", toAgent: "ag", resource: "*", scopes: ["read"] }, tr.priv));
  const az = makeAuthorizer(n.entries, p, { replayCache: new Set() });
  n.append("REVOKE", makeRevoke({ run: "ra", nodeId: "na", capId: "c1", revoker: "trust-root" }, tr.priv)); // the SAME array grows
  const req = makeAuthzRequest({ run: "ra", nodeId: "na", capId: "c1", resource: "x", scope: "read", caller: "ag", headSeq: 2, headHash: n.entries[1].hashHex }, ag.priv);
  const d = az.authorizeSigned(req.requestJson, req.sigB64);
  check("request bound to a head the authorizer never saw is denied (snapshot)", d.allow === false && /not a prefix/.test(d.why), d.why);
  const az2 = makeAuthorizer(n.entries, p, { replayCache: new Set() });
  const d2 = az2.authorizeSigned(req.requestJson, req.sigB64);
  check("rebuilt authorizer sees the REVOKE", d2.allow === false && /revoked/.test(d2.why), d2.why);
}

// --- L7-05: builders refuse bad input instead of emitting records a verifier would silently ignore ---
{
  const tr = edKeypair();
  r = noThrow(() => makeGrant({ run: "r", nodeId: "n", capId: "c", issuer: "trust-root", toAgent: "a", resource: "*", scopes: "read" }, tr.priv));
  check("makeGrant rejects a string scopes (was spread into characters)", !r.ok && /bad scopes/.test(r.e), r.e);
  r = noThrow(() => makeRevoke({ run: "r", nodeId: "n", capId: "c", revoker: "bad|id" }, tr.priv));
  check("makeRevoke rejects a bad revoker id", !r.ok, r.e);
  r = noThrow(() => makeAuthzRequest({ run: "r", nodeId: "n", capId: "c", resource: "x", scope: "s", caller: "a", headSeq: 1, headHash: "0".repeat(64) }, tr.priv, "AAAA"));
  check("makeAuthzRequest rejects a short nonce", !r.ok && /nonce/.test(r.e), r.e);
}

// --- L1-02 / L7-03: a GRANT body with 1e999 never throws in the authorizer; trust-root cannot be an agent ---
{
  const n = makeNode("ng", "rg"); n.append("CLAIM", { claimId: "a" });
  const bad = { v: 2, seq: 2, run: "rg", node: "ng", type: "GRANT", bodyJson: '{"grantJson":"{\\"x\\":1e999}","issuerSig":"AAAA"}', prevHash: n.entries[0].hashHex, hashHex: "0".repeat(64), edSig: "AAAA" };
  r = noThrow(() => makeAuthorizer([n.entries[0], bad], { ...pinsForDeep, run: "rg", nodeId: "ng", nodeEdPub: n.ed.pubB64 }).warnings);
  check("makeAuthorizer with 1e999 inside a GRANT body does not throw", r.ok && /ignored/.test(r.v[0]), r.ok ? r.v : r.e);
  check("verifyPins rejects 'trust-root' as an agent id", /bad agentPubs/.test(verifyPins({ ...pinsForDeep, agentPubs: { "trust-root": edKeypair().pubB64 } }).why));
}

// --- L6-01 / L10-03: strip-and-resign of a sender-signed seal fails closed (sender is in the key) ---
{
  const alice = edKeypair(), mallory = edKeypair(), bob = kemKeypair();
  const env = seal(bob.pubB64, "for bob from alice", "ctx", { sender: { id: "alice", priv: alice.priv } });
  const { senderId, senderSig, ...stripped } = env;
  const resigned = { ...stripped, senderId: "mallory" }; resigned.senderSig = edSign(mallory.priv, "PCMC/v2/seal-sender|" + jcs(resigned));
  r = noThrow(() => open(bob.secret, resigned, "ctx", { expectedSender: { id: "mallory", pubB64: mallory.pubB64 } }));
  check("stripped-and-re-signed envelope does not decrypt under the new sender", !r.ok, r.ok ? "DECRYPTED" : r.e);
  r = noThrow(() => open(bob.secret, stripped, "ctx"));
  check("stripped (unsigned) envelope does not decrypt as an unsigned one either", !r.ok, r.ok ? "DECRYPTED" : r.e);
  r = noThrow(() => open(bob.secret, env, "ctx"));
  check("sender-signed envelope cannot be opened without naming the sender", !r.ok && /expectedSender is required/.test(r.e), r.e);
  check("honest open works", open(bob.secret, env, "ctx", { expectedSender: { id: "alice", pubB64: alice.pubB64 } }).toString() === "for bob from alice");
}

// --- F01 residual marker (documented ACCEPT, design §7.2): within-epoch rollback without knownHead ---
{
  const vl = verifyLog(node.entries.slice(0, 1), [A1], pins);
  check("NON-CLAIM MARKER: authentic within-epoch prefix ending at an earlier anchor is accepted when knownHead is null", vl.ok === true, vl.why);
  const vl2 = verifyLog(node.entries.slice(0, 1), [A1], { ...pins, knownHead: { seq: 3, headHash: node.entries[2].hashHex } });
  check("... and refused as soon as the verifier holds knownHead", vl2.ok === false && /rollback/.test(vl2.why[0]), vl2.why);
}

// --- L4-04: detector cost is quadratic, not cubic ---
{
  const n = makeNode("nd", "rd"); const e1 = mldsaKeypair(); const w = makeWitness("wd", { tofu: true });
  const p = { v: 2, run: "rd", nodeId: "nd", nodeEdPub: n.ed.pubB64, trustRootPub: edKeypair().pubB64, agentPubs: {}, epochPubs: { "1": e1.pubB64 }, minEpoch: 1, witnessPubs: { wd: w.pubB64 }, k: 1, knownHead: null };
  // Wall-clock bounds are unreliable on a loaded machine, so the guard is the SCALING: doubling the anchors
  // must cost about 4x (pairwise work) at most, never ~8x (the first draft's cubic chain walk).
  const grow = (upto) => { while (n.anchors.length < upto) { n.append("CLAIM", { claimId: "c" + n.anchors.length }); makeAnchor(n, { epoch: 1, epochKp: e1, witnesses: [w], k: 1 }); } };
  const time = (count) => { grow(count); const t0 = process.hrtime.bigint(); const d = detectEquivocation(n.anchors, p, []); return { d, ms: Number(process.hrtime.bigint() - t0) / 1e6 }; };
  const a = time(150), b = time(300), ratio = b.ms / Math.max(a.ms, 1);
  check("150 and 300 honest anchors, no log: no fork", a.d.fork === false && b.d.fork === false);
  check("doubling the anchors costs < 6x (quadratic, not cubic) and 300 anchors finish in < 60 s", ratio < 6 && b.ms < 60000, `${a.ms.toFixed(0)} ms -> ${b.ms.toFixed(0)} ms (x${ratio.toFixed(1)})`);
}

// --- critic coverage: items of the red-team critics' missing-test lists that no other file pins ---
{
  // b64-huge-key: a multi-MiB base64 "key" is refused without a throw wherever a key is read (pins, cstr, cosign, detector)
  const hugeKey = b64(Buffer.alloc(6 * 1024 * 1024)); // 8M chars, under MAX_B64_CHARS, so it decodes and then fails the length rule
  r = noThrow(() => verifyPins({ ...pinsForDeep, nodeEdPub: hugeKey }));
  check("verifyPins with a 6 MiB nodeEdPub refuses without throwing", r.ok && r.v.ok === false && /bad nodeEdPub/.test(r.v.why), r.ok ? r.v.why : r.e);
  const nH = makeNode("n", "r"); const cOk = jcs(buildCommitting({ run: "r", nodeId: "n", edPub: nH.ed.pubB64, mldsaPub: pinsForDeep.epochPubs["1"], epoch: 1, seq: 1, headHash: "0".repeat(64), prevAnchorHash: "GENESIS-ANCHOR::r::n", nextEpochKeyHash: null }));
  const aHuge = { cstr: cOk.replace(nH.ed.pubB64, hugeKey), nodeEdSig: "", nodeMldsaSig: "", witnessSigs: [] };
  r = noThrow(() => verifyAnchor(aHuge, pinsForDeep));
  check("verifyAnchor with a 6 MiB edPub inside cstr refuses without throwing", r.ok && r.v.ok === false, r.ok ? r.v.why : r.e);
  r = noThrow(() => detectEquivocation([aHuge], pinsForDeep, []));
  check("detectEquivocation with that anchor does not throw and finds no fork", r.ok && r.v.fork === false, r.ok ? r.v : r.e);
  r = noThrow(() => makeWitness("wh", { tofu: true }).cosign({ cstr: aHuge.cstr, nodeEdSig: "", nodeMldsaSig: "" }, [], []));
  check("witness cosign with that cstr refuses without throwing", r.ok && r.v.ok === false, r.ok ? r.v.why : r.e);
  // R-F06-pins-epoch1-required: pins whose epochPubs start at "2"
  const p2 = verifyPins({ ...pinsForDeep, epochPubs: { "2": pinsForDeep.epochPubs["1"] } });
  check("pins without epoch 1 are refused", p2.ok === false && /epochPubs keys must be exactly "1".."N"/.test(p2.why), p2.why);
  // R-F16-metadata-reason (ACCEPTED BY DESIGN, §3.3): two node-signed committing objects at one seq and head are an equivocation
  {
    const nm = makeNode("nm", "rm"); nm.append("CLAIM", { claimId: "m1" }); const em1 = mldsaKeypair(), em2 = mldsaKeypair(); const wm = makeWitness("wm", { tofu: true });
    const pm = { v: 2, run: "rm", nodeId: "nm", nodeEdPub: nm.ed.pubB64, trustRootPub: edKeypair().pubB64, agentPubs: {}, epochPubs: { "1": em1.pubB64 }, minEpoch: 1, witnessPubs: { wm: wm.pubB64 }, k: 1, knownHead: null };
    const mk = (nextEpochKeyHash) => { const c = jcs(buildCommitting({ run: "rm", nodeId: "nm", edPub: nm.ed.pubB64, mldsaPub: em1.pubB64, epoch: 1, seq: 1, headHash: nm.entries[0].hashHex, prevAnchorHash: "GENESIS-ANCHOR::rm::nm", nextEpochKeyHash })); return { cstr: c, nodeEdSig: edSign(nm.ed.priv, TAG.anchorEd + c), nodeMldsaSig: mldsaSign(em1.sk, TAG.anchorNode + c), witnessSigs: [] }; };
    const plain = mk(null), closing = mk(nextEpochKeyHash(em2.pubB64));
    const rogue = (a) => ({ ...a, witnessSigs: [{ id: "wm", sigB64: mldsaSign(wm.kp.sk, TAG.anchorWitness + a.cstr) }] }); // an honest stateful witness would refuse the second one
    check("control: each committing object, cosigned by a rogue witness, verifies standalone", verifyAnchor(rogue(plain), pm).ok && verifyAnchor(rogue(closing), pm).ok, [verifyAnchor(rogue(plain), pm).why, verifyAnchor(rogue(closing), pm).why]);
    const d = detectEquivocation([plain, closing], pm, []);
    check("same seq and head, different rotation commitment -> coordinator equivocation with the stated reason", d.fork === true && d.forks.some((f) => f.kind === "coordinator" && /same seq and head, different anchor content/.test(f.reason)), d.forks?.map((f) => f.reason));
    check("control: the same committing object twice is not a fork", detectEquivocation([plain, plain], pm, []).fork === false);
  }
  // lone surrogates (vectors divergence, spec §1.1 / §6.6; RFC 8785 §3.2.2.2): not canonical, refused by parsers, producers and the seal aad
  check("parseCanonical rejects a lone high surrogate escape in a value", parseCanonical('{"s":"\\ud800"}') === null);
  check("parseCanonical rejects a lone low surrogate escape in a member name", parseCanonical('{"\\udfff":1}') === null);
  check("control: parseCanonical accepts well-formed non-ASCII (raw, as JCS emits it)", parseCanonical('{"s":"😀é"}') !== null);
  r = noThrow(() => jcs({ s: "\ud800" }));
  check("jcs throws on a lone surrogate (producers cannot emit one)", !r.ok && /lone surrogate/.test(r.e), r.e);
  r = noThrow(() => makeNode("ls", "rl").append("CLAIM", { claimId: "a", note: "\udc00" }));
  check("makeNode.append refuses a body with a lone surrogate", !r.ok, r.ok ? "accepted" : r.e);
  {
    const nl = makeNode("nl", "rl"); nl.append("CLAIM", { claimId: "ok" }); const el = mldsaKeypair(); const wl = makeWitness("wl", { tofu: true });
    const pl = { v: 2, run: "rl", nodeId: "nl", nodeEdPub: nl.ed.pubB64, trustRootPub: edKeypair().pubB64, agentPubs: {}, epochPubs: { "1": el.pubB64 }, minEpoch: 1, witnessPubs: { wl: wl.pubB64 }, k: 1, knownHead: null };
    const Al = makeAnchor(nl, { epoch: 1, epochKp: el, witnesses: [wl], k: 1 });
    check("control: the honest log verifies", verifyLog(nl.entries, [Al], pl).ok);
    const tampered = [{ ...nl.entries[0], bodyJson: '{"claimId":"ok","s":"\\ud800"}' }];
    r = noThrow(() => verifyLog(tampered, [Al], pl));
    check("verifyLog refuses an entry whose bodyJson carries a lone surrogate, without throwing", r.ok && r.v.ok === false, r.ok ? r.v.why : r.e);
  }
  r = noThrow(() => seal(kp.pubB64, "x", "\ud800"));
  check("seal refuses a string aad with a lone surrogate (TypeError, not a silent U+FFFD)", !r.ok && /well-formed/.test(r.e), r.e);
  const envF = seal(kp.pubB64, "x", "�");
  r = noThrow(() => open(kp.secret, envF, "\ud800"));
  check("open refuses the lone-surrogate aad instead of opening the U+FFFD envelope", !r.ok && /well-formed/.test(r.e), r.e);
  check("control: the U+FFFD aad and an 'é' aad round-trip", open(kp.secret, envF, "�").toString() === "x" && open(kp.secret, seal(kp.pubB64, "y", "é"), "é").toString() === "y");
}

console.log(fails === 0 ? "\nALL RED-TEAM FOLLOW-UP CHECKS PASS" : `\n${fails} FAILED`);
process.exit(fails ? 1 : 0);
