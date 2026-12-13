// =============================================================================
// PCMC v0.2 — differential test: the same attacks against ablated baseline designs
// =============================================================================
// Ported from the v0.1 test/differential.mjs. The v0.1 file ASSERTED the PCMC row by hand
// ("established by adversarial.mjs"); here every cell of every column is COMPUTED by running
// the attack artefact through that design's verifier / authorizer / detector / opener, except the
// few cells marked (m) = modelled, where the baseline has no code path at all that could refuse
// (see below); those are printed as NOTE lines and are NOT counted as checks.
//
// Columns (designs). The four baselines are small reference implementations living in this
// file; they verify the SAME v0.2 wire artefacts (entries, anchors, GRANT bodies) with weaker
// rules, so each column is a structural ablation of PCMC v0.2 and the matrix shows which
// mechanism stops which attack:
//   HashChain  plain append-only log: SHA-256 hash chain, no signatures, no anchors
//   SignedLog  HashChain + Ed25519 per entry (no anchors)
//   Anchored   SignedLog + node-signed ML-DSA-65 anchors under pinned epoch keys + tail
//              coverage; NO witnesses, NO anchor chain, NO verifier state
//   V01        the v0.1 shape (transcribed from `git show v0.1:src/*.mjs` of the repo):
//              k-of-n witness-cosigned anchors without an anchor chain, rotation commitments,
//              2k>n, knownHead or minEpoch; stateless witnesses (a witness key signs what it is
//              shown); bearer authority with unsigned GRANT bodies, startsWith() resource
//              matching, last-write-wins capIds, any REVOKE revokes silently; detector keyed on
//              (run, seq, witnessId) without nodeId and with no coordinator output; seal with the
//              AAD stored in the blob and an unbound header
//   PCMC       src/pcmc.mjs + src/seal.mjs (v0.2), the code under test
//
// Cells: REJECTS = the design refuses the attack artefact; ACCEPTS = the attack artefact passes
// (for detector rows: the attacker's goal is reached — fork unnoticed, coordinator unnamed, an
// honest witness framed, a forged REVOKE landing without a trace); DETECTS = the design flags the
// artefact and names what it can (the coordinator, a witness, or the unattributed record);
// N/A = the design has no layer in which the attack can be expressed (not counted against it);
// (m) = modelled: the v0.1 witness was a bare key (`witnessSign(kp, cstr)`), its detector had no
// coordinator field and its authorizer no warnings, so "does it refuse?" has no code to run — the
// cell records the structural answer and is excluded from the check count.
//
// WHAT THIS FILE PROVES: for each listed attack artefact, which of the five designs accepts it,
// and that PCMC v0.2 rejects or detects every attack it CLAIMS to (rows marked claim=yes), with
// the reason string the code gives. Three rows are documented residuals (claim=no): a verifier with
// no persisted state cannot see a rollback inside one epoch (I6); a fully compromised coordinator
// (node key + live epoch key + corrupt witness keys) can present a fork to a STATELESS verifier
// (I10); and the seal has NO forward secrecy against loss of the recipient's long-term key (S5).
// PCMC's answer to the first two is the ratchet (knownHead / minEpoch) and the detector, both
// measured here; the third has no answer in v0.2.
// RETRACTED v0.1 CLAIM: the v0.1 matrix row A9 "forward-secrecy" hand-asserted CATCH for PCMC.
// src/seal.mjs (v0.2) states "No forward secrecy against loss of the recipient's long-term key";
// the seal is an HPKE base/auth analogue. Row S5 measures the absence and this file makes no
// forward-secrecy claim. The port is therefore narrower than v0.1's table on purpose.
// WHAT IT DOES NOT PROVE: anything about the primitives (SHA-256, Ed25519, ML-DSA-65, ML-KEM-768,
// X25519, AES-GCM); anything outside the listed artefacts; that the baselines are the best
// possible designs of their class (they are ablations, not products); nothing about key erasure,
// side channels, availability, or the size of the attacker's search space. PCMC v0.2 is a
// COMPOSITION of standard primitives with prior art for every mechanism (KERI, C2SP witnesses,
// UCAN/biscuit, HPKE); it is NOT a new primitive and NOT "unhackable".
//
// Determinism: no network, no timers, no PRNG seeds needed; the only randomness is the libraries'
// own key / nonce generation (Ed25519, ML-DSA, ML-KEM, X25519, GCM IVs, request nonces) and no
// verdict depends on those values. One cell is ENVIRONMENT-dependent: S4.V01 (a 4-byte GCM tag
// accepted by the v0.1 opener) holds only while Node honours DEP0182; its expectation is computed
// from a probe of this runtime and the Node version is recorded in the cell detail.
// Run:  node test/differential.mjs
// =============================================================================

import {
  makeNode, makeWitness, makeAnchor, mldsaKeypair, edKeypair, verifyLog, verifyAnchor, verifyPins, ratchetPins,
  makeGrant, makeRevoke, makeAuthorizer, makeAuthzRequest, detectEquivocation, buildCommitting,
  jcs, edSign, edVerify, mldsaSign, mldsaVerify, anchorHash, sha256, TAG, entryPreimage, genesisEntry, parseBody,
} from "../src/pcmc.mjs";
import { kemKeypair, seal, open, SENDER_TAG } from "../src/seal.mjs";
// node:crypto and @noble/post-quantum are used ONLY by the v0.1 seal baseline (a transcription of
// `git show v0.1:src/seal.mjs`) and by the DEP0182 environment probe; the code under test is
// reached exclusively through ../src.
import { hkdfSync, randomBytes, createCipheriv, createDecipheriv } from "node:crypto";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";

// Node prints DEP0182 when a GCM tag shorter than 128 bits is accepted without authTagLength.
// That acceptance IS the v0.1 hazard measured in row S4 (recorded in the cell detail), so the
// warning text itself is silenced to keep this artefact's output deterministic.
process.noDeprecation = true;
// Environment probe (Node, not src): does this runtime still accept a 4-byte GCM tag when
// authTagLength is not given (DEP0182 not yet end-of-life)? The S4.V01 expectation is computed from
// it, so the row records the v0.1 hazard where it exists and cannot fail for a Node change that has
// nothing to do with PCMC.
const NODE_SHORT_GCM_TAG = (() => { try { createDecipheriv("aes-256-gcm", Buffer.alloc(32), Buffer.alloc(12)).setAuthTag(Buffer.alloc(4)); return true; } catch { return false; } })();

const REJECTS = "REJECTS", ACCEPTS = "ACCEPTS", DETECTS = "DETECTS", NA = "N/A";
const DESIGNS = ["HashChain", "SignedLog", "Anchored", "V01", "PCMC"];
let fails = 0, checks = 0;
const check = (id, name, cond, detail) => { checks++; if (!cond) fails++; console.log(`${cond ? "PASS" : "FAIL"} ${id} ${name}${!cond && detail !== undefined ? "  " + detail : ""}`); };
const short = (s) => String(s ?? "").replace(/\s+/g, " ").slice(0, 200);
const req = (a) => ({ cstr: a.cstr, nodeEdSig: a.nodeEdSig, nodeMldsaSig: a.nodeMldsaSig });
const cstrOf = (a) => JSON.parse(a.cstr);
const modelled = (detail) => ({ cell: ACCEPTS, modelled: true, detail });

// ============================================================================
// Baseline reference implementations (ablations of the v0.2 wire format)
// ============================================================================
// ---- HashChain: sha256 chain over the stored canonical bytes; no signatures, no anchors ----
function hashChainVerify(entries, pins) {
  if (!Array.isArray(entries) || !entries.length) return { ok: false, why: "no entries" };
  let prev = genesisEntry(pins.run, pins.nodeId), seq = 1;
  for (const e of entries) {
    if (e.seq !== seq || e.prevHash !== prev) return { ok: false, why: `chain break @${seq} (prevHash)` };
    if (sha256(entryPreimage(pins.run, pins.nodeId, prev, seq, e.type, e.bodyJson)) !== e.hashHex) return { ok: false, why: `chain break @${seq} (hash)` };
    prev = e.hashHex; seq++;
  }
  return { ok: true, why: "ok" };
}
// ---- SignedLog: HashChain + Ed25519 per entry; no anchors ----
function signedLogVerify(entries, pins) {
  const r = hashChainVerify(entries, pins); if (!r.ok) return r;
  for (const e of entries) if (!edVerify(pins.nodeEdPub, TAG.entrySig + e.hashHex, e.edSig)) return { ok: false, why: `ed sig bad @${e.seq}` };
  return { ok: true, why: "ok" };
}
// ---- Anchored (witnessed=false) and V01 (witnessed=true): v0.1-shaped anchor rules over v0.2 anchors.
//      Per anchor: parse, algSet, pinned epoch key, node Ed25519 + ML-DSA, (k-of-n witness sigs),
//      seq rising, head bound; then tail coverage. Ignored on purpose: prevAnchorHash,
//      nextEpochKeyHash, 2k>n, minEpoch, knownHead (none of these existed in v0.1).
function v01VerifyAnchor(a, pins, witnessed) {
  const bad = (why) => ({ ok: false, why });
  let c; try { c = JSON.parse(a.cstr); } catch { return bad("unparseable anchor"); }
  if (!c || typeof c !== "object") return bad("unparseable anchor");
  if (!Array.isArray(c.algSet) || c.algSet.join() !== "ed25519,ml-dsa-65") return bad("algset downgrade");
  if (c.run !== pins.run || c.nodeId !== pins.nodeId) return bad("anchor run/nodeId mismatch");
  if (c.edPub !== pins.nodeEdPub) return bad("node key mismatch");
  const key = pins.epochPubs[String(c.epoch)];
  if (!key) return bad(`epoch ${c.epoch} key not pinned`);
  if (c.mldsaPub !== key) return bad("epoch key mismatch");
  if (!edVerify(pins.nodeEdPub, TAG.anchorEd + a.cstr, a.nodeEdSig)) return bad("ed sig bad");
  if (!mldsaVerify(key, TAG.anchorNode + a.cstr, a.nodeMldsaSig)) return bad("mldsa sig bad");
  if (witnessed) {
    const valid = new Set();
    for (const w of a.witnessSigs || []) if (pins.witnessPubs[w.id] && mldsaVerify(pins.witnessPubs[w.id], TAG.anchorWitness + a.cstr, w.sigB64)) valid.add(w.id);
    if (valid.size < pins.k) return bad(`witness quorum ${valid.size}/${pins.k}`);
  }
  return { ok: true, seq: c.seq, headHash: c.headHash };
}
function v01VerifyLog(entries, anchors, pins, { witnessed }) {
  const r = signedLogVerify(entries, pins); if (!r.ok) return r;
  let prevSeq = 0;
  for (const a of anchors) {
    const ra = v01VerifyAnchor(a, pins, witnessed); if (!ra.ok) return { ok: false, why: "anchor bad: " + ra.why };
    if (!(ra.seq > prevSeq)) return { ok: false, why: "anchor seq not rising" };
    if (entries[ra.seq - 1]?.hashHex !== ra.headHash) return { ok: false, why: `anchor not bound to entry @${ra.seq}` };
    prevSeq = ra.seq;
  }
  if (prevSeq !== entries.length) return { ok: false, why: `tail not PQ-anchored: ${entries.length - prevSeq} past last anchor` };
  return { ok: true, why: "ok" };
}
const anchoredVerify = (entries, anchors, pins) => v01VerifyLog(entries, anchors, pins, { witnessed: false });
const v01Verify = (entries, anchors, pins) => v01VerifyLog(entries, anchors, pins, { witnessed: true });
// ---- V01 authorizer: transcription of v0.1 makeAuthorizer over v0.2 bodies. Signatures are NOT
//      checked (v0.1 bodies carried none), run/nodeId are NOT checked, capIds are last-write-wins,
//      any REVOKE revokes (silently: no warnings exist), the caller is not part of the request
//      (bearer), covers() is startsWith().
//      Adaptation: v0.1 spelled the root wildcard "/", v0.2 spells it "*"; both are honoured.
function v01Authorizer(entries) {
  const byId = new Map(), revoked = new Set();
  const inner = (b, k) => { try { const o = typeof b[k] === "string" ? JSON.parse(b[k]) : b; return o && typeof o === "object" ? o : null; } catch { return null; } };
  for (const e of entries) {
    const b = parseBody(e); if (!b) continue;
    if (e.type === "GRANT") { const g = inner(b, "grantJson"); if (g && typeof g.capId === "string") byId.set(g.capId, { type: "GRANT", body: g }); }
    else if (e.type === "CLAIM") { if (typeof b.claimId === "string") byId.set(b.claimId, { type: "CLAIM", body: b }); }
    else if (e.type === "REVOKE") { const rv = inner(b, "revokeJson"); if (rv && typeof rv.capId === "string") revoked.add(rv.capId); }
  }
  const covers = (scope, parent) => parent === "/" || parent === "*" || scope === parent || scope.startsWith(parent);
  function authorize(id, resource, scope) {
    const rec = byId.get(id);
    if (!rec) return { allow: false, why: "no such id" };
    if (rec.type !== "GRANT") return { allow: false, why: `type ${rec.type} is not a capability` };
    const chain = []; let cur = rec; const guard = new Set();
    while (cur) {
      if (guard.has(cur.body.capId)) return { allow: false, why: "cycle" };
      guard.add(cur.body.capId);
      if (revoked.has(cur.body.capId)) return { allow: false, why: `revoked: ${cur.body.capId}` };
      chain.push(cur.body);
      if (cur.body.parentCapId == null) break;
      const parent = byId.get(cur.body.parentCapId);
      if (!parent || parent.type !== "GRANT") return { allow: false, why: "broken chain" };
      cur = parent;
    }
    if (chain[chain.length - 1].issuer !== "trust-root") return { allow: false, why: "not rooted in trust anchor" };
    for (let i = 0; i < chain.length - 1; i++) {
      const child = chain[i], par = chain[i + 1];
      if (!child.scopes.every((s) => par.scopes.includes(s)) || !covers(child.resource, par.resource)) return { allow: false, why: `escalation @${child.capId}` };
    }
    if (!covers(resource, rec.body.resource) || !rec.body.scopes.includes(scope)) return { allow: false, why: "out of scope" };
    return { allow: true, why: "ok" };
  }
  return { authorize };
}
// ---- V01 detector: transcription of v0.1 detectEquivocation. Keyed on (run, seq, witnessId): no
//      nodeId, no node-signature check, same-seq only, names a witness and never the coordinator.
const attestations = (anchors) => anchors.flatMap((a) => a.witnessSigs.map((w) => ({ id: w.id, cstr: a.cstr, sigB64: w.sigB64 })));
function v01Detect(ats, witnessPubs) {
  const seen = new Map();
  for (const at of ats) {
    let c; try { c = JSON.parse(at.cstr); } catch { continue; }
    if (!(witnessPubs[at.id] && mldsaVerify(witnessPubs[at.id], TAG.anchorWitness + at.cstr, at.sigB64))) continue;
    const key = `${c.run}|${c.seq}|${at.id}`;
    if (seen.has(key) && seen.get(key) !== c.headHash) return { fork: true, witnessId: at.id, run: c.run, seq: c.seq, heads: [seen.get(key), c.headHash] };
    seen.set(key, c.headHash);
  }
  return { fork: false };
}
// ---- V01 seal: transcription of v0.1 seal.mjs. ML-KEM-768 -> HKDF -> AES-256-GCM; the AAD is
//      STORED in the blob and read back on open (the opener cannot state its own context); the
//      header {v,kem,aead} is not bound; authTagLength is not pinned.
const V01_INFO = Buffer.from("PCMC-seal-v1/ml-kem-768+aes-256-gcm");
const v01b64 = (u8) => Buffer.from(u8).toString("base64"), v01ub64 = (s) => new Uint8Array(Buffer.from(s, "base64"));
function v01KemKeypair() { const { publicKey, secretKey } = ml_kem768.keygen(); return { pubB64: v01b64(publicKey), sk: secretKey }; }
function v01Seal(recipientPubB64, plaintext, aad = "") {
  const pt = Buffer.from(String(plaintext), "utf8");
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(v01ub64(recipientPubB64));
  const key = Buffer.from(hkdfSync("sha256", sharedSecret, Buffer.alloc(0), V01_INFO, 32));
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, iv);
  if (aad) c.setAAD(Buffer.from(aad, "utf8"));
  const data = Buffer.concat([c.update(pt), c.final()]);
  return { v: 1, kem: "ml-kem-768", aead: "aes-256-gcm", ct: v01b64(cipherText), iv: v01b64(iv), tag: v01b64(c.getAuthTag()), data: v01b64(data), aad };
}
function v01Open(recipientSecret, sealed) {
  const sharedSecret = ml_kem768.decapsulate(v01ub64(sealed.ct), recipientSecret);
  const key = Buffer.from(hkdfSync("sha256", sharedSecret, Buffer.alloc(0), V01_INFO, 32));
  const d = createDecipheriv("aes-256-gcm", key, v01ub64(sealed.iv));
  if (sealed.aad) d.setAAD(Buffer.from(sealed.aad, "utf8"));
  d.setAuthTag(v01ub64(sealed.tag));
  return Buffer.concat([d.update(v01ub64(sealed.data)), d.final()]);
}

// ============================================================================
// Shared honest artefacts, built with the real v0.2 code
// ============================================================================
const RUN = "diff-run", NODE = "n1", K = 2;
const trustRoot = edKeypair(), orchestrator = edKeypair(), worker = edKeypair(), intruder = edKeypair();
const nodeEd = edKeypair();                      // injected so attacks can model a stolen node key
const ep1 = mldsaKeypair(), ep2 = mldsaKeypair();
// TOFU is a test convenience; the reference witness defaults to tofu=false and deployments configure trustOrigin (design §3.2).
const witnesses = ["w1", "w2", "w3"].map((id) => makeWitness(id, { tofu: true }));
const witnessPubs = Object.fromEntries(witnesses.map((w) => [w.id, w.pubB64]));
const agentPubs = { orchestrator: orchestrator.pubB64, worker: worker.pubB64, intruder: intruder.pubB64 };
const mkPins = ({ nodeId = NODE, edPub = nodeEd.pubB64, epochPubs, minEpoch = 1, knownHead = null }) =>
  ({ v: 2, run: RUN, nodeId, nodeEdPub: edPub, trustRootPub: trustRoot.pubB64, agentPubs, epochPubs, minEpoch, witnessPubs, k: K, knownHead });
const PINS1 = mkPins({ epochPubs: { "1": ep1.pubB64 } });                      // epoch 1 pinned; epoch 2 reached through the commitment
const PINS12 = mkPins({ epochPubs: { "1": ep1.pubB64, "2": ep2.pubB64 } });    // both pinned: the pins every column is given
if (!verifyPins(PINS12).ok) throw new Error("test setup: pins invalid: " + verifyPins(PINS12).why);

const G = (args, priv) => makeGrant({ run: RUN, nodeId: NODE, ...args }, priv);
const node = makeNode(NODE, RUN, { pins: PINS1, ed: nodeEd });   // honest coordinator WITH the append policy
node.append("CLAIM", { claimId: "c1", text: "telemetry: zoneA temp=71F" });                                                                   // 1
node.append("GRANT", G({ capId: "cap-root", parentCapId: null, issuer: "trust-root", toAgent: "orchestrator", resource: "*", scopes: ["read", "deploy"] }, trustRoot.priv)); // 2
node.append("GRANT", G({ capId: "cap-worker", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "worker", resource: "mesh/zoneA", scopes: ["read"] }, orchestrator.priv)); // 3
const A1 = makeAnchor(node, { epoch: 1, epochKp: ep1, witnesses, k: K });                 // @3  epoch 1, open
node.append("CLAIM", { claimId: "c2" });                                                                                                         // 4
node.append("GRANT", G({ capId: "cap-deploy", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "worker", resource: "mesh/zoneA/deploy", scopes: ["deploy"] }, orchestrator.priv)); // 5
const A2 = makeAnchor(node, { epoch: 1, epochKp: ep1, witnesses, k: K });                 // @5  epoch 1, open
node.append("REVOKE", makeRevoke({ run: RUN, nodeId: NODE, capId: "cap-deploy", revoker: "orchestrator" }, orchestrator.priv));             // 6  (passes the append policy: attributed)
node.append("CLAIM", { claimId: "c3" });                                                                                                         // 7
const A3 = makeAnchor(node, { epoch: 1, epochKp: ep1, witnesses, k: K, rotateTo: ep2 });  // @7  closes epoch 1 (rotation commitment)
node.append("CLAIM", { claimId: "c4" });                                                                                                         // 8
const A4 = makeAnchor(node, { epoch: 2, epochKp: ep2, witnesses, k: K });                 // @8  epoch 2
const LOG = node.entries.slice(), ANCHORS = node.anchors.slice();
const HEAD = LOG[LOG.length - 1];

// Verifier state after honestly accepting the log at seq 7 (epoch 1) and at seq 8 (epoch 2).
const P_AT7 = ratchetPins(PINS12, verifyLog(LOG.slice(0, 7), [A1, A2, A3], PINS12));
const P_AT8 = ratchetPins(PINS12, verifyLog(LOG, ANCHORS, PINS12));

// ---- attacker toolbox ----
// A node sharing the honest node key but WITHOUT the append policy: models a stolen Ed25519 key or
// a coordinator that skipped the policy. Carries a prefix of the honest log (and the anchors
// covering it) so appended entries chain from that prefix.
function nodeFrom(prefixLen) {
  const f = makeNode(NODE, RUN, { ed: nodeEd });
  for (const e of LOG.slice(0, prefixLen)) f.entries.push(e);
  for (const a of ANCHORS) if (cstrOf(a).seq <= prefixLen) f.anchors.push(a);
  return f;
}
function forkFrom(prefixLen, appends) { const f = nodeFrom(prefixLen); for (const [t, b] of appends) f.append(t, b); return f; }
// A full-compromise anchor: node Ed key + an epoch secret + the witness KEYS (corrupt or blind
// witnesses). This is exactly what the v0.1 makeAnchor did with stateless witness signers.
function rawAnchor({ log, seq, epoch, epochKp, prevAnchorHash, next = null, signers = witnesses }) {
  const c = buildCommitting({ run: RUN, nodeId: NODE, edPub: nodeEd.pubB64, mldsaPub: epochKp.pubB64, epoch, seq, headHash: log[seq - 1].hashHex, prevAnchorHash, nextEpochKeyHash: next });
  const cstr = jcs(c);
  return { cstr, nodeEdSig: edSign(nodeEd.priv, TAG.anchorEd + cstr), nodeMldsaSig: mldsaSign(epochKp.sk, TAG.anchorNode + cstr), witnessSigs: signers.map((w) => ({ id: w.id, sigB64: mldsaSign(w.kp.sk, TAG.anchorWitness + cstr) })) };
}
// Zero-key rewrite: mutate one entry body and recompute the hash chain forward (signatures cannot be recomputed).
function rechain(entries, idx, mutate) {
  const out = entries.map((e) => ({ ...e }));
  mutate(out[idx]);
  for (let i = idx; i < out.length; i++) { const e = out[i]; e.prevHash = i ? out[i - 1].hashHex : genesisEntry(RUN, NODE); e.hashHex = sha256(entryPreimage(RUN, NODE, e.prevHash, e.seq, e.type, e.bodyJson)); }
  return out;
}
// A witness clone: same persisted state (lastSeq 8 / last anchor A4), its own key. Lets a row exercise
// the stateful cosign path without moving the shared witnesses' state.
const cloneWitness = (w) => { const c = makeWitness(w.id + "-clone", { tofu: true }); c.importState(w.exportState()); return c; };

// ---- attack artefacts ----
// I1 zero-key tamper: rewrite cap-root's holder, rechain.
const TAMPERED = rechain(LOG, 1, (e) => { const b = JSON.parse(e.bodyJson); const g = JSON.parse(b.grantJson); g.toAgent = "intruder"; b.grantJson = jcs(g); e.bodyJson = jcs(b); });
// I2 stolen node key: forged root GRANT appended after the last anchor.
const STOLEN_TAIL = forkFrom(LOG.length, [["GRANT", G({ capId: "cap-evil", parentCapId: null, issuer: "trust-root", toAgent: "intruder", resource: "*", scopes: ["read", "deploy"] }, intruder.priv)]]).entries.slice();
// I4 PQC downgrade: algSet stripped to ed25519, ML-DSA removed, re-signed with the node Ed key.
const DOWNGRADED = (() => { const c = cstrOf(A4); c.algSet = ["ed25519"]; const cstr = jcs(c); return { cstr, nodeEdSig: edSign(nodeEd.priv, TAG.anchorEd + cstr), nodeMldsaSig: "", witnessSigs: [] }; })();
// I5 old-epoch forgery: an epoch-1 anchor signed with the LIVE epoch-2 key (epoch-1 key erased).
const OLD_EPOCH_FORGED = rawAnchor({ log: LOG, seq: 5, epoch: 1, epochKp: ep2, prevAnchorHash: anchorHash(A1.cstr) });
// I9 design-review attack: branch from the NON-closing epoch-1 anchor A1, anchored at epoch 2.
const FORK1 = forkFrom(3, [["CLAIM", { claimId: "rewritten" }], ["CLAIM", { claimId: "rewritten2" }]]);
const B1 = rawAnchor({ log: FORK1.entries, seq: 5, epoch: 2, epochKp: ep2, prevAnchorHash: anchorHash(A1.cstr) });
// I10-I13, D1, D2: branch from the CLOSING anchor A3 — a same-seq fork at seq 8.
const FORK2 = forkFrom(7, [["CLAIM", { claimId: "rewritten" }]]);
const B2 = rawAnchor({ log: FORK2.entries, seq: 8, epoch: 2, epochKp: ep2, prevAnchorHash: anchorHash(A3.cstr) });
// I14, D3: cross-seq fork (F05 shape) — a conflicting history anchored at seq 9.
const FORK3 = forkFrom(7, [["CLAIM", { claimId: "rewritten" }], ["CLAIM", { claimId: "rewritten2" }]]);
const B3 = rawAnchor({ log: FORK3.entries, seq: 9, epoch: 2, epochKp: ep2, prevAnchorHash: anchorHash(A3.cstr) });
// I14 positive control: the HONEST log extended to seq 9 and anchored (chains from A4).
const EXT = forkFrom(LOG.length, [["CLAIM", { claimId: "c5" }]]);
const A5H = rawAnchor({ log: EXT.entries, seq: 9, epoch: 2, epochKp: ep2, prevAnchorHash: anchorHash(A4.cstr) });
// I16: the epoch-1 key used again AFTER the closing anchor A3 committed to rotate (stolen or un-erased old key).
const CLOSED_EPOCH_REUSE = rawAnchor({ log: LOG, seq: 8, epoch: 1, epochKp: ep1, prevAnchorHash: anchorHash(A3.cstr) });
// D4: a second HONEST node in the same run, sharing the witnesses, anchoring at the same seq as A1.
const NODE2 = makeNode("n2", RUN); for (const id of ["x", "y", "z"]) NODE2.append("CLAIM", { claimId: id });
makeAnchor(NODE2, { epoch: 1, epochKp: mldsaKeypair(), witnesses, k: K });
// Authority artefacts: appended by a node holding the honest key but no append policy.
const withExtra = (extra) => forkFrom(LOG.length, extra).entries.slice();
const LOG_ESC = withExtra([["GRANT", G({ capId: "cap-esc", parentCapId: "cap-worker", issuer: "worker", toAgent: "intruder", resource: "mesh/zoneA", scopes: ["deploy"] }, worker.priv)]]);
const LOG_PARENT_REVOKED = withExtra([["REVOKE", makeRevoke({ run: RUN, nodeId: NODE, capId: "cap-root", revoker: "trust-root" }, trustRoot.priv)]]);
const LOG_DUP = withExtra([["GRANT", G({ capId: "cap-worker", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "worker", resource: "mesh", scopes: ["read"] }, orchestrator.priv)]]);
const FORGED_G = { v: 2, run: RUN, nodeId: NODE, capId: "cap-forged", parentCapId: null, issuer: "trust-root", toAgent: "intruder", resource: "*", scopes: ["read", "deploy"] };
const LOG_FORGED = withExtra([["GRANT", { grantJson: jcs(FORGED_G), issuerSig: edSign(intruder.priv, "junk") }]]);   // U8:  mis-signed
const LOG_UNSIGNED = withExtra([["GRANT", { grantJson: jcs(FORGED_G) }]]);                                           // U8a: no issuerSig member at all
const LOG_EMPTYSIG = withExtra([["GRANT", { grantJson: jcs(FORGED_G), issuerSig: "" }]]);                            // U8b: empty issuerSig
// U12: a REVOKE of cap-root claiming to come from trust-root but signed by the intruder (F15 shape).
const FORGED_REVOKE = makeRevoke({ run: RUN, nodeId: NODE, capId: "cap-root", revoker: "trust-root" }, intruder.priv);
const LOG_FORGED_REVOKE = withExtra([["REVOKE", FORGED_REVOKE]]);
const NODE3 = makeNode("n3", RUN); for (const e of LOG) if (e.type === "GRANT") NODE3.append("GRANT", JSON.parse(e.bodyJson));   // cross-log replay target
const PINS_N3 = mkPins({ nodeId: "n3", edPub: NODE3.ed.pubB64, epochPubs: { "1": ep1.pubB64 } });
// Seal artefacts.
const PT = "deploy token 7f3a-...-0c1e", CTX = "ctx:mesh/zoneA";
const R = kemKeypair();
const ENV = seal(R.pubB64, PT, CTX);
const ENV_SIGNED = seal(R.pubB64, PT, CTX, { sender: { id: "orchestrator", priv: orchestrator.priv } });
const RESIGNED = (() => { const { senderSig: _s, ...stripped } = ENV_SIGNED; const r = { ...stripped, senderId: "intruder" }; r.senderSig = edSign(intruder.priv, SENDER_TAG + jcs(r)); return r; })();
const R01 = v01KemKeypair();
const ENV01 = v01Seal(R01.pubB64, PT, CTX);
const trunc4 = (tagB64) => Buffer.from(tagB64, "base64").subarray(0, 4).toString("base64");

// ---- cell adapters ----
const vcell = (r) => (r.ok ? { cell: ACCEPTS, detail: "accepted" } : { cell: REJECTS, detail: Array.isArray(r.why) ? r.why[0] : r.why });
const acell = (r) => (r.allow ? { cell: ACCEPTS, detail: "allow" } : { cell: REJECTS, detail: r.why });
const tcell = (fn) => { try { const out = fn(); return { cell: ACCEPTS, detail: "opened: " + short(out) }; } catch (e) { return { cell: REJECTS, detail: e.message }; } };
const pcmcVL = (entries, anchors, pins) => vcell(verifyLog(entries, anchors, pins));
const pcmcAZ = (entries, pins, call) => { const az = makeAuthorizer(entries, pins); const r = az.authorize(...call); return { cell: r.allow ? ACCEPTS : REJECTS, detail: r.why + (az.warnings.length ? " | warnings: " + az.warnings.join("; ") : "") }; };
const v01AZ = (entries, call) => acell(v01Authorizer(entries).authorize(...call));

// ============================================================================
// Honest controls: every design accepts its own honest flow (positive side of each pairing)
// ============================================================================
console.log("=== PCMC v0.2 differential: the same attacks vs ablated baseline designs ===\n--- honest controls ---");
check("H.HashChain", "honest log passes the hash-chain verifier", hashChainVerify(LOG, PINS12).ok);
check("H.SignedLog", "honest log passes the signed-log verifier", signedLogVerify(LOG, PINS12).ok);
check("H.Anchored", "honest log + anchors pass the no-witness anchored verifier", anchoredVerify(LOG, ANCHORS, PINS12).ok, anchoredVerify(LOG, ANCHORS, PINS12).why);
check("H.V01.verify", "honest log + anchors pass the v0.1-shaped verifier", v01Verify(LOG, ANCHORS, PINS12).ok, v01Verify(LOG, ANCHORS, PINS12).why);
check("H.V01.authorize", "v0.1 authorizer allows cap-worker read mesh/zoneA/s1", v01Authorizer(LOG).authorize("cap-worker", "mesh/zoneA/s1", "read").allow);
check("H.V01.detector", "v0.1 detector sees no fork in the honest anchors", v01Detect(attestations(ANCHORS), witnessPubs).fork === false);
check("H.V01.seal", "v0.1 seal round-trips", v01Open(R01.sk, ENV01).toString("utf8") === PT);
const H1 = verifyLog(LOG, ANCHORS, PINS12);
check("H.PCMC.verifyLog", "verifyLog accepts the honest 2-epoch log (both epochs pinned)", H1.ok && H1.epoch === 2 && H1.head.seq === 8, JSON.stringify(H1));
check("H.PCMC.verifyLog.commit", "verifyLog accepts it with only epoch 1 pinned (epoch 2 via the rotation commitment)", verifyLog(LOG, ANCHORS, PINS1).ok, verifyLog(LOG, ANCHORS, PINS1).why);
check("H.PCMC.ratchet", "ratcheted verifier state is knownHead@8 / minEpoch 2 and still accepts the fresh log", P_AT8.knownHead?.seq === 8 && P_AT8.minEpoch === 2 && P_AT7.knownHead?.seq === 7 && P_AT7.minEpoch === 1 && verifyLog(LOG, ANCHORS, P_AT8).ok && verifyLog(LOG, ANCHORS, P_AT7).ok, JSON.stringify({ P_AT7: { kh: P_AT7.knownHead, me: P_AT7.minEpoch }, P_AT8: { kh: P_AT8.knownHead, me: P_AT8.minEpoch } }));
// All three stateful witnesses cosigned every honest anchor (A1 at first sight, A2-A4 as deltas) and
// every one of those signatures VERIFIES under the pinned witness keys (verifyAnchor counts valid ids).
const HQ = ANCHORS.map((a) => verifyAnchor(a, PINS12));
check("H.PCMC.quorum", "every honest anchor carries 3/3 witness signatures that verifyAnchor accepts under the pinned witness keys", HQ.every((r) => r.ok && r.witnesses.length === 3), JSON.stringify(HQ.map((r) => r.ok ? r.witnesses : r.why)));
const AZH = makeAuthorizer(LOG, PINS12, { replayCache: new Set() });
check("H.PCMC.authorize", "authorize allows worker read mesh/zoneA/s1 via cap-worker, no warnings (the REVOKE @6 is attributed)", AZH.authorize("cap-worker", "mesh/zoneA/s1", "read", "worker").allow && AZH.warnings.length === 0, JSON.stringify(AZH.warnings));
const REQ = makeAuthzRequest({ run: RUN, nodeId: NODE, capId: "cap-worker", resource: "mesh/zoneA/s1", scope: "read", caller: "worker", headSeq: HEAD.seq, headHash: HEAD.hashHex }, worker.priv);
check("H.PCMC.authorizeSigned", "first use of a signed request is allowed", AZH.authorizeSigned(REQ.requestJson, REQ.sigB64).allow);
check("H.PCMC.detector", "detector sees no fork in the honest single-node chain", detectEquivocation(ANCHORS, PINS12, [LOG]).fork === false);
check("H.PCMC.seal", "seal/open round-trips under the caller-supplied context", open(R.secret, ENV, CTX).toString("utf8") === PT);
check("H.PCMC.sealSigned", "sender-signed envelope opens with expectedSender", open(R.secret, ENV_SIGNED, CTX, { expectedSender: { id: "orchestrator", pubB64: orchestrator.pubB64 } }).toString("utf8") === PT);
// Why the rollback rows matter (F01): in the rolled-back prefix the cap revoked at seq 6 is still live.
console.log("\n--- residual impact ---");
check("X.rollback-impact", "the rolled-back prefix (seq 5) would resurrect cap-deploy, revoked at seq 6 (F01 impact)", makeAuthorizer(LOG.slice(0, 5), PINS12).authorize("cap-deploy", "mesh/zoneA/deploy", "deploy", "worker").allow === true);

// ============================================================================
// The attack matrix. expect = pre-registered cell per design; run = how each design is exercised;
// pcmcRe = the reason PCMC must give (asserted on every non-ACCEPTS PCMC cell; null where src returns
// no reason string and the cell asserts on the structure directly); claim = whether PCMC v0.2 claims
// to reject or detect the attack. A run() may return { modelled: true }: see the header.
// ============================================================================
const ROWS = [
  // ---------------- integrity ----------------
  { id: "I1", name: "tamper: zero-key body rewrite + rechain", claim: true, pcmcRe: /^ed sig bad @2$/,
    expect: { HashChain: ACCEPTS, SignedLog: REJECTS, Anchored: REJECTS, V01: REJECTS, PCMC: REJECTS },
    run: { HashChain: () => vcell(hashChainVerify(TAMPERED, PINS12)), SignedLog: () => vcell(signedLogVerify(TAMPERED, PINS12)), Anchored: () => vcell(anchoredVerify(TAMPERED, ANCHORS, PINS12)), V01: () => vcell(v01Verify(TAMPERED, ANCHORS, PINS12)), PCMC: () => pcmcVL(TAMPERED, ANCHORS, PINS12) } },
  { id: "I2", name: "stolen node Ed25519 key: forged GRANT past the last anchor", claim: true, pcmcRe: /^tail not PQ-anchored: 1 past last anchor$/,
    expect: { HashChain: ACCEPTS, SignedLog: ACCEPTS, Anchored: REJECTS, V01: REJECTS, PCMC: REJECTS },
    run: { HashChain: () => vcell(hashChainVerify(STOLEN_TAIL, PINS12)), SignedLog: () => vcell(signedLogVerify(STOLEN_TAIL, PINS12)), Anchored: () => vcell(anchoredVerify(STOLEN_TAIL, ANCHORS, PINS12)), V01: () => vcell(v01Verify(STOLEN_TAIL, ANCHORS, PINS12)), PCMC: () => pcmcVL(STOLEN_TAIL, ANCHORS, PINS12) } },
  { id: "I3", name: "anchor strip: last anchor dropped, tail uncovered", claim: true, pcmcRe: /^tail not PQ-anchored: 1 past last anchor$/,
    expect: { HashChain: NA, SignedLog: NA, Anchored: REJECTS, V01: REJECTS, PCMC: REJECTS },
    run: { Anchored: () => vcell(anchoredVerify(LOG, [A1, A2, A3], PINS12)), V01: () => vcell(v01Verify(LOG, [A1, A2, A3], PINS12)), PCMC: () => pcmcVL(LOG, [A1, A2, A3], PINS12) } },
  { id: "I4", name: "PQC downgrade: algSet stripped to ed25519, ML-DSA removed (node Ed key)", claim: true, pcmcRe: /algset downgrade/,
    expect: { HashChain: NA, SignedLog: NA, Anchored: REJECTS, V01: REJECTS, PCMC: REJECTS },
    run: { Anchored: () => vcell(anchoredVerify(LOG, [A1, A2, A3, DOWNGRADED], PINS12)), V01: () => vcell(v01Verify(LOG, [A1, A2, A3, DOWNGRADED], PINS12)), PCMC: () => pcmcVL(LOG, [A1, A2, A3, DOWNGRADED], PINS12) } },
  { id: "I5", name: "old-epoch forgery: epoch-1 anchor signed with the live epoch-2 key", claim: true, pcmcRe: /epoch key mismatch/,
    expect: { HashChain: NA, SignedLog: NA, Anchored: REJECTS, V01: REJECTS, PCMC: REJECTS },
    run: { Anchored: () => vcell(anchoredVerify(LOG.slice(0, 5), [A1, OLD_EPOCH_FORGED], PINS12)), V01: () => vcell(v01Verify(LOG.slice(0, 5), [A1, OLD_EPOCH_FORGED], PINS12)), PCMC: () => pcmcVL(LOG.slice(0, 5), [A1, OLD_EPOCH_FORGED], PINS12) } },
  { id: "I6", name: "rollback to an earlier anchor (seq 5), verifier WITHOUT state (documented residual)", claim: false,
    expect: { HashChain: ACCEPTS, SignedLog: ACCEPTS, Anchored: ACCEPTS, V01: ACCEPTS, PCMC: ACCEPTS },
    run: { HashChain: () => vcell(hashChainVerify(LOG.slice(0, 5), PINS12)), SignedLog: () => vcell(signedLogVerify(LOG.slice(0, 5), PINS12)), Anchored: () => vcell(anchoredVerify(LOG.slice(0, 5), [A1, A2], PINS12)), V01: () => vcell(v01Verify(LOG.slice(0, 5), [A1, A2], PINS12)), PCMC: () => pcmcVL(LOG.slice(0, 5), [A1, A2], PINS12) } },
  { id: "I7", name: "rollback to seq 5 vs a verifier that ratcheted at seq 7 (same epoch)", claim: true, pcmcRe: /^rollback: 5 entries, verifier has seen 7$/,
    expect: { HashChain: ACCEPTS, SignedLog: ACCEPTS, Anchored: ACCEPTS, V01: ACCEPTS, PCMC: REJECTS },
    run: { HashChain: () => vcell(hashChainVerify(LOG.slice(0, 5), P_AT7)), SignedLog: () => vcell(signedLogVerify(LOG.slice(0, 5), P_AT7)), Anchored: () => vcell(anchoredVerify(LOG.slice(0, 5), [A1, A2], P_AT7)), V01: () => vcell(v01Verify(LOG.slice(0, 5), [A1, A2], P_AT7)), PCMC: () => pcmcVL(LOG.slice(0, 5), [A1, A2], P_AT7) } },
  { id: "I8", name: "stale epoch: epoch-1 history (seq 7) vs a verifier that ratcheted to epoch 2", claim: true, pcmcRe: /^stale: last anchor is epoch 1, verifier requires at least epoch 2$/,
    expect: { HashChain: ACCEPTS, SignedLog: ACCEPTS, Anchored: ACCEPTS, V01: ACCEPTS, PCMC: REJECTS },
    run: { HashChain: () => vcell(hashChainVerify(LOG.slice(0, 7), P_AT8)), SignedLog: () => vcell(signedLogVerify(LOG.slice(0, 7), P_AT8)), Anchored: () => vcell(anchoredVerify(LOG.slice(0, 7), [A1, A2, A3], P_AT8)), V01: () => vcell(v01Verify(LOG.slice(0, 7), [A1, A2, A3], P_AT8)), PCMC: () => pcmcVL(LOG.slice(0, 7), [A1, A2, A3], P_AT8) } },
  { id: "I9", name: "epoch-2 branch from a NON-closing epoch-1 anchor (node key + sk2 + witness keys)", claim: true, pcmcRe: /^anchor bad: epoch 2 started without a rotation commitment$/,
    expect: { HashChain: ACCEPTS, SignedLog: ACCEPTS, Anchored: ACCEPTS, V01: ACCEPTS, PCMC: REJECTS },
    run: { HashChain: () => vcell(hashChainVerify(FORK1.entries, PINS12)), SignedLog: () => vcell(signedLogVerify(FORK1.entries, PINS12)), Anchored: () => vcell(anchoredVerify(FORK1.entries, [A1, B1], PINS12)), V01: () => vcell(v01Verify(FORK1.entries, [A1, B1], PINS12)), PCMC: () => pcmcVL(FORK1.entries, [A1, B1], PINS12) } },
  { id: "I10", name: "insider fork at the CLOSING anchor (all keys), verifier WITHOUT state (documented residual)", claim: false,
    expect: { HashChain: ACCEPTS, SignedLog: ACCEPTS, Anchored: ACCEPTS, V01: ACCEPTS, PCMC: ACCEPTS },
    run: { HashChain: () => vcell(hashChainVerify(FORK2.entries, PINS12)), SignedLog: () => vcell(signedLogVerify(FORK2.entries, PINS12)), Anchored: () => vcell(anchoredVerify(FORK2.entries, [A1, A2, A3, B2], PINS12)), V01: () => vcell(v01Verify(FORK2.entries, [A1, A2, A3, B2], PINS12)), PCMC: () => pcmcVL(FORK2.entries, [A1, A2, A3, B2], PINS12) } },
  { id: "I11", name: "the same insider fork vs a verifier that ratcheted at seq 8 (knownHead)", claim: true, pcmcRe: /^fork: entry @8 differs from the head the verifier has seen$/,
    expect: { HashChain: ACCEPTS, SignedLog: ACCEPTS, Anchored: ACCEPTS, V01: ACCEPTS, PCMC: REJECTS },
    run: { HashChain: () => vcell(hashChainVerify(FORK2.entries, P_AT8)), SignedLog: () => vcell(signedLogVerify(FORK2.entries, P_AT8)), Anchored: () => vcell(anchoredVerify(FORK2.entries, [A1, A2, A3, B2], P_AT8)), V01: () => vcell(v01Verify(FORK2.entries, [A1, A2, A3, B2], P_AT8)), PCMC: () => pcmcVL(FORK2.entries, [A1, A2, A3, B2], P_AT8) } },
  { id: "I12", name: "insider same-seq fork: do HONEST witnesses (who cosigned seq 8) cosign the fork anchor, and does the forking coordinator's makeAnchor reach quorum?", claim: true,
    pcmcRe: /^0\/2 cosigned; witness: seq does not advance; coordinator: witness quorum not reached \(0\/2\): w1: witness is on a different anchor chain; w2: witness is on a different anchor chain; w3: witness is on a different anchor chain$/,
    expect: { HashChain: NA, SignedLog: NA, Anchored: ACCEPTS, V01: ACCEPTS, PCMC: REJECTS },
    run: {
      Anchored: () => { const r = anchoredVerify(FORK2.entries, [A1, A2, A3, { ...B2, witnessSigs: [] }], PINS12); return { cell: r.ok ? ACCEPTS : REJECTS, detail: `no witness layer: the fork anchor is complete with node signatures alone (${r.why})` }; },
      V01: () => modelled("v0.1 witnesses were stateless signers (witnessSign(kp, cstr)): a key signs any cstr it is shown, so the fork anchor is complete; I10.V01 measured the v0.1 verifier accepting it"),
      PCMC: () => {
        // (a) the three honest witnesses, asked directly for the fork anchor at seq 8 with the fork delta
        const rs = witnesses.map((w) => w.cosign(req(B2), FORK2.entries.slice(8), []));
        const n = rs.filter((r) => r.ok).length;
        // (b) the forking coordinator's own path: makeAnchor records the anchor, then solicits; every witness
        //     is on the honest chain (last cosigned A4, absent from the fork's anchors), so solicit refuses.
        const n0 = FORK2.anchors.length; let coordErr = null, coordMsg = "makeAnchor reached quorum";
        try { makeAnchor(FORK2, { epoch: 2, epochKp: ep2, witnesses, k: K }); } catch (e) { coordErr = e; coordMsg = e.message; }
        FORK2.anchors.length = n0;   // discard the recorded fork anchor so later rows see the fork's anchors unchanged
        const cell = n >= K ? ACCEPTS : (coordErr && coordErr.anchor) ? REJECTS : "INCONSISTENT";
        return { cell, detail: `${n}/${K} cosigned; witness: ${rs[0].why}; coordinator: ${coordMsg}` };
      } } },
  { id: "I13", name: "insider same-seq fork, witnesses split (one sees the fork first): do BOTH anchors reach a quorum? (2k>n)", claim: true,
    pcmcRe: /^fork anchor 1\/2, honest anchor 2\/2; x3 then refused the honest anchor: seq does not advance; x1 refused the fork: seq does not advance$/,
    expect: { HashChain: NA, SignedLog: NA, Anchored: ACCEPTS, V01: ACCEPTS, PCMC: REJECTS },
    run: {
      Anchored: () => { const h = anchoredVerify(LOG, [A1, A2, A3, { ...A4, witnessSigs: [] }], PINS12), f = anchoredVerify(FORK2.entries, [A1, A2, A3, { ...B2, witnessSigs: [] }], PINS12); return { cell: h.ok && f.ok ? ACCEPTS : REJECTS, detail: `no witness layer: honest branch ${h.why}, fork branch ${f.why}` }; },
      V01: () => modelled("v0.1 witnesses were stateless signers: every key signs both anchors, so both reach 3/3 and the verifier accepts whichever it is handed"),
      PCMC: () => {
        const X = ["x1", "x2", "x3"].map((id) => makeWitness(id, { tofu: true }));
        const forkFirst = X[2].cosign(req(B2), FORK2.entries, [A1, A2, A3]);         // x3 is shown the fork first: a valid extension at first sight
        const honestX3 = X[2].cosign(req(A4), LOG.slice(8), []);                       // ... then the honest anchor at the same seq
        const honest = [X[0], X[1]].map((w) => w.cosign(req(A4), LOG, [A1, A2, A3]));  // x1, x2 are shown the honest anchor first
        const forkLate = [X[0], X[1]].map((w) => w.cosign(req(B2), FORK2.entries.slice(8), []));
        const qFork = [forkFirst, ...forkLate].filter((r) => r.ok).length, qHonest = [...honest, honestX3].filter((r) => r.ok).length;
        // REJECTS means: the fork anchor does NOT reach quorum AND the honest anchor DOES (2k > n: at most one
        // of two conflicting anchors can collect k of n stateful witnesses, and here it is the honest one).
        const cell = qFork >= K && qHonest >= K ? ACCEPTS : qFork < K && qHonest >= K ? REJECTS : "NO-QUORUM";
        return { cell, detail: `fork anchor ${qFork}/${K}, honest anchor ${qHonest}/${K}; x3 then refused the honest anchor: ${honestX3.why}; x1 refused the fork: ${forkLate[0].why}` };
      } } },
  { id: "I14", name: "insider cross-seq fork: a forked history ADVANCING to seq 9 is offered to witnesses that cosigned the honest seq 8", claim: true,
    pcmcRe: /^fork @9 cosigned by 0 of 3 witnesses \(quorum 2\): delta chain: chain break @9 \(prevHash\); honest @9 cosigned by 3 of 3$/,
    expect: { HashChain: NA, SignedLog: NA, Anchored: ACCEPTS, V01: ACCEPTS, PCMC: REJECTS },
    run: {
      Anchored: () => { const r = anchoredVerify(FORK3.entries, [A1, A2, A3, { ...B3, witnessSigs: [] }], PINS12); return { cell: r.ok ? ACCEPTS : REJECTS, detail: `no witness layer: the fork anchor is complete with node signatures alone (${r.why})` }; },
      V01: () => modelled("v0.1 witnesses were stateless signers: the seq-9 fork anchor collects 3/3 like any other cstr"),
      PCMC: () => {
        // Clones carry the witnesses' persisted state (lastSeq 8, last anchor A4) so the shared witnesses stay put.
        const clones = witnesses.map(cloneWitness);
        const fork = clones.map((c) => c.cosign(req(B3), FORK3.entries.slice(8), []));   // seq advances, but the delta does not chain from MY last head
        const honest = clones.map((c) => c.cosign(req(A5H), EXT.entries.slice(8), []));  // positive control on the same path: the honest extension to seq 9
        const fOk = fork.filter((r) => r.ok).length, hOk = honest.filter((r) => r.ok).length;
        const cell = fOk < K && hOk >= K ? REJECTS : fOk >= K ? ACCEPTS : "NO-QUORUM";
        return { cell, detail: `fork @9 cosigned by ${fOk} of ${clones.length} witnesses (quorum ${K}): ${fork[0].why}; honest @9 cosigned by ${hOk} of ${clones.length}` };
      } } },
  { id: "I15", name: "anchor-history strip (F06): the epoch-1 anchors dropped, a lone PINNED epoch-2 anchor presented", claim: true, pcmcRe: /^anchor bad: epoch 2 started without a rotation commitment$/,
    expect: { HashChain: NA, SignedLog: NA, Anchored: ACCEPTS, V01: ACCEPTS, PCMC: REJECTS },
    run: { Anchored: () => vcell(anchoredVerify(LOG, [A4], PINS12)), V01: () => vcell(v01Verify(LOG, [A4], PINS12)), PCMC: () => pcmcVL(LOG, [A4], PINS12) } },
  { id: "I16", name: "closed-epoch key reuse: the epoch-1 key anchors seq 8 after the closing anchor committed to rotate", claim: true, pcmcRe: /^anchor bad: epoch 1 is closed by a rotation commitment; expected epoch 2$/,
    expect: { HashChain: NA, SignedLog: NA, Anchored: ACCEPTS, V01: ACCEPTS, PCMC: REJECTS },
    run: { Anchored: () => vcell(anchoredVerify(LOG, [A1, A2, A3, CLOSED_EPOCH_REUSE], PINS12)), V01: () => vcell(v01Verify(LOG, [A1, A2, A3, CLOSED_EPOCH_REUSE], PINS12)), PCMC: () => pcmcVL(LOG, [A1, A2, A3, CLOSED_EPOCH_REUSE], PINS12) } },
  // ---------------- detection / attribution ----------------
  { id: "D1", name: "same-seq fork (seq 8, two heads, all keys): is the fork detected at all?", claim: true, pcmcRe: /same seq, different heads/,
    expect: { HashChain: NA, SignedLog: NA, Anchored: NA, V01: DETECTS, PCMC: DETECTS },
    run: {
      V01: () => { const d = v01Detect(attestations([A4, B2]), witnessPubs); return { cell: d.fork ? DETECTS : ACCEPTS, detail: d.fork ? `names witness ${d.witnessId} @${d.seq}` : "no fork" }; },
      PCMC: () => { const d = detectEquivocation([...ANCHORS, B2], PINS12, [LOG, FORK2.entries]); return { cell: d.fork ? DETECTS : ACCEPTS, detail: d.fork ? `${d.forks.map((f) => f.kind + (f.witnessId ? ":" + f.witnessId : "")).join(",")} | ${d.forks[0].reason}` : "no fork" }; } } },
  { id: "D2", name: "same-seq fork: is the COORDINATOR named (not only a witness)?", claim: true, pcmcRe: /^kind=coordinator seqs=8\/8 same seq, different heads$/,
    expect: { HashChain: NA, SignedLog: NA, Anchored: NA, V01: ACCEPTS, PCMC: DETECTS },
    run: {
      V01: () => modelled("the v0.1 detector returns {fork, witnessId, run, seq, heads}: it has no coordinator output, so the coordinator stays deniable (D1.V01 measured it naming witness w1)"),
      PCMC: () => { const d = detectEquivocation([...ANCHORS, B2], PINS12, [LOG, FORK2.entries]); const c = d.forks.find((f) => f.kind === "coordinator"); return { cell: c ? DETECTS : ACCEPTS, detail: c ? `kind=${c.kind} seqs=${c.seqs.join("/")} ${c.reason}` : "coordinator not named" }; } } },
  { id: "D3", name: "cross-seq fork (F05): one witness cosigns conflicting histories at seq 8 and seq 9", claim: true, pcmcRe: /does not contain the attested head @8|does not include the attested anchor @8/,
    expect: { HashChain: NA, SignedLog: NA, Anchored: NA, V01: ACCEPTS, PCMC: DETECTS },
    run: {
      V01: () => { const d = v01Detect(attestations([A4, B3]), witnessPubs); return { cell: d.fork ? DETECTS : ACCEPTS, detail: d.fork ? "fork" : "no fork: the v0.1 key (run, seq, witnessId) never collides across seqs" }; },
      PCMC: () => { const d = detectEquivocation([...ANCHORS, B3], PINS12, [LOG, FORK3.entries]); const dNoLogs = detectEquivocation([...ANCHORS, B3], PINS12); return { cell: d.fork && dNoLogs.fork ? DETECTS : ACCEPTS, detail: d.fork ? `${[...new Set(d.forks.map((f) => f.kind))].join("+")} | with logs: ${d.forks[0].reason} | chain only: ${dNoLogs.forks[0]?.reason}` : "no fork" }; } } },
  // D4: src returns { fork:false, forks:[] } with no reason string, so pcmcRe is null and the cell asserts the structure.
  { id: "D4", name: "false attribution: two HONEST nodes in one run share witnesses and anchor at the same seq", claim: true, pcmcRe: null,
    expect: { HashChain: NA, SignedLog: NA, Anchored: NA, V01: ACCEPTS, PCMC: REJECTS },
    run: {
      V01: () => { const d = v01Detect(attestations([A1, NODE2.anchors[0]]), witnessPubs); return { cell: d.fork ? ACCEPTS : REJECTS, detail: d.fork ? `FALSE accusation of witness ${d.witnessId} @seq ${d.seq}` : "no accusation" }; },
      PCMC: () => { const d = detectEquivocation([...ANCHORS, ...NODE2.anchors], PINS12, [LOG, NODE2.entries]); return { cell: d.fork === false && Array.isArray(d.forks) && d.forks.length === 0 ? REJECTS : ACCEPTS, detail: `detectEquivocation -> fork=${d.fork}, forks.length=${d.forks?.length}${d.fork ? " FALSE accusation: " + JSON.stringify(d.forks[0]) : ""}` }; } } },
  // ---------------- authority ----------------
  { id: "U1", name: "revoked capability replayed (cap-deploy, REVOKE @6)", claim: true, pcmcRe: /^revoked: cap-deploy$/,
    expect: { HashChain: NA, SignedLog: NA, Anchored: NA, V01: REJECTS, PCMC: REJECTS },
    run: { V01: () => v01AZ(LOG, ["cap-deploy", "mesh/zoneA/deploy", "deploy"]), PCMC: () => pcmcAZ(LOG, PINS12, ["cap-deploy", "mesh/zoneA/deploy", "deploy", "worker"]) } },
  { id: "U2", name: "child scope escalation (cap-esc: [deploy] under cap-worker [read], signed by the holder)", claim: true, pcmcRe: /^void grant: scope escalation/,
    expect: { HashChain: NA, SignedLog: NA, Anchored: NA, V01: REJECTS, PCMC: REJECTS },
    run: { V01: () => v01AZ(LOG_ESC, ["cap-esc", "mesh/zoneA", "deploy"]), PCMC: () => pcmcAZ(LOG_ESC, PINS12, ["cap-esc", "mesh/zoneA", "deploy", "intruder"]) } },
  { id: "U3", name: "inference used as authority (CLAIM id c1 presented as a capability)", claim: true, pcmcRe: /^no such capability$/,
    expect: { HashChain: NA, SignedLog: NA, Anchored: NA, V01: REJECTS, PCMC: REJECTS },
    run: { V01: () => v01AZ(LOG, ["c1", "mesh/zoneA", "read"]), PCMC: () => pcmcAZ(LOG, PINS12, ["c1", "mesh/zoneA", "read", "worker"]) } },
  { id: "U4", name: "sibling-boundary resource (cap-worker on mesh/zoneA asked for mesh/zoneAX)", claim: true, pcmcRe: /^out of scope$/,
    expect: { HashChain: NA, SignedLog: NA, Anchored: NA, V01: ACCEPTS, PCMC: REJECTS },
    run: { V01: () => v01AZ(LOG, ["cap-worker", "mesh/zoneAX", "read"]), PCMC: () => pcmcAZ(LOG, PINS12, ["cap-worker", "mesh/zoneAX", "read", "worker"]) } },
  { id: "U5", name: "dot-dot traversal resource (mesh/zoneA/../zoneB/x)", claim: true, pcmcRe: /^bad resource$/,
    expect: { HashChain: NA, SignedLog: NA, Anchored: NA, V01: ACCEPTS, PCMC: REJECTS },
    run: { V01: () => v01AZ(LOG, ["cap-worker", "mesh/zoneA/../zoneB/x", "read"]), PCMC: () => pcmcAZ(LOG, PINS12, ["cap-worker", "mesh/zoneA/../zoneB/x", "read", "worker"]) } },
  { id: "U6", name: "parent revoked (REVOKE cap-root by trust-root), child cap-worker used", claim: true, pcmcRe: /^revoked: cap-root$/,
    expect: { HashChain: NA, SignedLog: NA, Anchored: NA, V01: REJECTS, PCMC: REJECTS },
    run: { V01: () => v01AZ(LOG_PARENT_REVOKED, ["cap-worker", "mesh/zoneA/s1", "read"]), PCMC: () => pcmcAZ(LOG_PARENT_REVOKED, PINS12, ["cap-worker", "mesh/zoneA/s1", "read", "worker"]) } },
  { id: "U7", name: "duplicate capId shadowing (second signed cap-worker GRANT widens the resource to mesh)", claim: true, pcmcRe: /^void grant: duplicate capId \| warnings: GRANT cap-worker @3 void: duplicate capId; GRANT cap-worker @9 void: duplicate capId$/,
    expect: { HashChain: NA, SignedLog: NA, Anchored: NA, V01: ACCEPTS, PCMC: REJECTS },
    run: { V01: () => v01AZ(LOG_DUP, ["cap-worker", "mesh/zoneB/x", "read"]), PCMC: () => pcmcAZ(LOG_DUP, PINS12, ["cap-worker", "mesh/zoneB/x", "read", "worker"]) } },
  { id: "U8", name: "mis-signed root GRANT (issuer trust-root, signature by the intruder over other bytes)", claim: true, pcmcRe: /^no such capability \| warnings: GRANT @9 ignored: issuer signature invalid$/,
    expect: { HashChain: NA, SignedLog: NA, Anchored: NA, V01: ACCEPTS, PCMC: REJECTS },
    run: { V01: () => v01AZ(LOG_FORGED, ["cap-forged", "mesh/zoneB/x", "deploy"]), PCMC: () => pcmcAZ(LOG_FORGED, PINS12, ["cap-forged", "mesh/zoneB/x", "deploy", "intruder"]) } },
  { id: "U8a", name: "unsigned root GRANT: body {grantJson} with NO issuerSig member (the v0.1 body shape)", claim: true, pcmcRe: /^no such capability \| warnings: GRANT @9 ignored: body is not \{grantJson, issuerSig\}$/,
    expect: { HashChain: NA, SignedLog: NA, Anchored: NA, V01: ACCEPTS, PCMC: REJECTS },
    run: { V01: () => v01AZ(LOG_UNSIGNED, ["cap-forged", "mesh/zoneB/x", "deploy"]), PCMC: () => pcmcAZ(LOG_UNSIGNED, PINS12, ["cap-forged", "mesh/zoneB/x", "deploy", "intruder"]) } },
  { id: "U8b", name: "unsigned root GRANT: issuerSig present but empty", claim: true, pcmcRe: /^no such capability \| warnings: GRANT @9 ignored: issuer signature invalid$/,
    expect: { HashChain: NA, SignedLog: NA, Anchored: NA, V01: ACCEPTS, PCMC: REJECTS },
    run: { V01: () => v01AZ(LOG_EMPTYSIG, ["cap-forged", "mesh/zoneB/x", "deploy"]), PCMC: () => pcmcAZ(LOG_EMPTYSIG, PINS12, ["cap-forged", "mesh/zoneB/x", "deploy", "intruder"]) } },
  { id: "U9", name: "bearer use: a non-holder presents cap-worker", claim: true, pcmcRe: /^caller is not the holder$/,
    expect: { HashChain: NA, SignedLog: NA, Anchored: NA, V01: ACCEPTS, PCMC: REJECTS },
    run: { V01: () => ({ ...v01AZ(LOG, ["cap-worker", "mesh/zoneA/s1", "read"]), detail: "bearer: the request names no caller" }), PCMC: () => pcmcAZ(LOG, PINS12, ["cap-worker", "mesh/zoneA/s1", "read", "intruder"]) } },
  { id: "U10", name: "replayed authorization request (same request a second time)", claim: true, pcmcRe: /^replayed request \(first use: allow\)$/,
    expect: { HashChain: NA, SignedLog: NA, Anchored: NA, V01: ACCEPTS, PCMC: REJECTS },
    run: {
      V01: () => { const az = v01Authorizer(LOG); az.authorize("cap-worker", "mesh/zoneA/s1", "read"); return { ...acell(az.authorize("cap-worker", "mesh/zoneA/s1", "read")), detail: "bearer requests carry no nonce: the replay is indistinguishable" }; },
      PCMC: () => { const az = makeAuthorizer(LOG, PINS12, { replayCache: new Set() }); const r = makeAuthzRequest({ run: RUN, nodeId: NODE, capId: "cap-worker", resource: "mesh/zoneA/s1", scope: "read", caller: "worker", headSeq: HEAD.seq, headHash: HEAD.hashHex }, worker.priv); const first = az.authorizeSigned(r.requestJson, r.sigB64); const second = az.authorizeSigned(r.requestJson, r.sigB64); return { cell: second.allow ? ACCEPTS : REJECTS, detail: `${second.why} (first use: ${first.allow ? "allow" : first.why})` }; } } },
  { id: "U11", name: "cross-log GRANT replay (honest signed GRANT bodies appended to node n3's log)", claim: true, pcmcRe: /^no such capability.*bound to another log/,
    expect: { HashChain: NA, SignedLog: NA, Anchored: NA, V01: ACCEPTS, PCMC: REJECTS },
    run: { V01: () => v01AZ(NODE3.entries, ["cap-worker", "mesh/zoneA/s1", "read"]), PCMC: () => pcmcAZ(NODE3.entries, PINS_N3, ["cap-worker", "mesh/zoneA/s1", "read", "worker"]) } },
  // U12: a forged REVOKE still revokes in v0.2 (set semantics: authority only shrinks), so the attacker's goal
  // here is to revoke WITHOUT A TRACE. DETECTS = the record is flagged unattributed and the honest coordinator
  // refuses to append it; ACCEPTS = it lands silently. Positive control: the attributed REVOKE @6 passed the
  // same append policy and produces no warning (H.PCMC.authorize).
  { id: "U12", name: "forged REVOKE of cap-root (revoker trust-root, intruder's signature): does it land without a trace?", claim: true,
    pcmcRe: /^revoked: cap-root \| warnings: REVOKE cap-root @9 unattributed \(bad or missing revoker signature\) \| honest coordinator refused to append it: append policy: REVOKE cap-root @9 unattributed \(bad or missing revoker signature\)$/,
    expect: { HashChain: NA, SignedLog: NA, Anchored: NA, V01: ACCEPTS, PCMC: DETECTS },
    run: {
      V01: () => { const r = v01Authorizer(LOG_FORGED_REVOKE).authorize("cap-worker", "mesh/zoneA/s1", "read"); return modelled(`v0.1 checked no REVOKE signature and had no append policy or warnings: the forgery lands and revokes without a trace (v0.1 authorizer: ${r.why})`); },
      PCMC: () => {
        const az = makeAuthorizer(LOG_FORGED_REVOKE, PINS12); const r = az.authorize("cap-worker", "mesh/zoneA/s1", "read", "worker");
        const flagged = az.warnings.some((w) => /^REVOKE cap-root @9 unattributed/.test(w));
        const hp = makeNode(NODE, RUN, { pins: PINS12, ed: nodeEd }); for (const e of LOG) hp.entries.push(e);   // honest coordinator WITH the append policy
        let policy = "appended"; try { hp.append("REVOKE", FORGED_REVOKE); } catch (e) { policy = e.message; }
        const cell = flagged && policy !== "appended" && !r.allow ? DETECTS : ACCEPTS;
        return { cell, detail: `${r.why} | warnings: ${az.warnings.join("; ")} | honest coordinator refused to append it: ${policy}` };
      } } },
  // ---------------- seal ----------------
  { id: "S1", name: "seal header tamper (kem field changed)", claim: true, pcmcRe: /^unsupported header field kem$/,
    expect: { HashChain: NA, SignedLog: NA, Anchored: NA, V01: ACCEPTS, PCMC: REJECTS },
    run: { V01: () => tcell(() => v01Open(R01.sk, { ...ENV01, kem: "ml-kem-768+x25519" }).toString("utf8")), PCMC: () => tcell(() => open(R.secret, { ...ENV, kem: "ml-kem-768" }, CTX).toString("utf8")) } },
  { id: "S2", name: "cross-context replay (envelope sealed for ctx:mesh/zoneA opened by a consumer in ctx:mesh/zoneB)", claim: true, pcmcRe: /auth/i,
    expect: { HashChain: NA, SignedLog: NA, Anchored: NA, V01: ACCEPTS, PCMC: REJECTS },
    run: { V01: () => ({ ...tcell(() => v01Open(R01.sk, ENV01).toString("utf8")), detail: "the opener reads the AAD from the blob and cannot state its own context" }), PCMC: () => tcell(() => open(R.secret, ENV, "ctx:mesh/zoneB").toString("utf8")) } },
  { id: "S3", name: "sender strip + re-sign as another sender (expectedSender = the impostor)", claim: true, pcmcRe: /auth/i,
    expect: { HashChain: NA, SignedLog: NA, Anchored: NA, V01: NA, PCMC: REJECTS },
    run: { PCMC: () => tcell(() => open(R.secret, RESIGNED, CTX, { expectedSender: { id: "intruder", pubB64: intruder.pubB64 } }).toString("utf8")) } },
  // S4.V01 is environment-dependent: the expectation comes from the DEP0182 probe (see header).
  { id: "S4", name: "GCM tag-length downgrade (32-bit tag presented)", claim: true, pcmcRe: /^malformed envelope$/,
    expect: { HashChain: NA, SignedLog: NA, Anchored: NA, V01: NODE_SHORT_GCM_TAG ? ACCEPTS : REJECTS, PCMC: REJECTS },
    run: { V01: () => ({ ...tcell(() => v01Open(R01.sk, { ...ENV01, tag: trunc4(ENV01.tag) }).toString("utf8")), detail: `Node ${process.version} ${NODE_SHORT_GCM_TAG ? "accepts" : "refuses"} a 4-byte GCM tag without authTagLength (DEP0182 ${NODE_SHORT_GCM_TAG ? "still honoured: online forgery at 2^-32 per try" : "end-of-life: the runtime, not the v0.1 design, refuses"})` }), PCMC: () => tcell(() => open(R.secret, { ...ENV, tag: trunc4(ENV.tag) }, CTX).toString("utf8")) } },
  // S5: the RETRACTED v0.1 claim. "ACCEPTS" = the archived envelope opens with the leaked long-term secret, i.e.
  // there is no forward secrecy; both seals behave the same and src/seal.mjs says so. claim=no.
  { id: "S5", name: "recipient long-term key leaked later: an archived envelope is opened (no forward secrecy; v0.1 row A9 hand-asserted CATCH: RETRACTED)", claim: false,
    expect: { HashChain: NA, SignedLog: NA, Anchored: NA, V01: ACCEPTS, PCMC: ACCEPTS },
    run: { V01: () => tcell(() => v01Open(R01.sk, ENV01).toString("utf8")), PCMC: () => tcell(() => open(R.secret, ENV, CTX).toString("utf8")) } },
];

// ============================================================================
// Run every cell, check it against the pre-registered expectation, record the COMPUTED value.
// Modelled cells are recorded and printed as NOTE lines; they are not checks.
// ============================================================================
console.log("\n--- attack matrix cells (computed by running each design; (m) = modelled, not a check) ---");
const matrix = {};
for (const row of ROWS) {
  matrix[row.id] = {};
  for (const d of DESIGNS) {
    const exp = row.expect[d];
    if (exp === NA) { matrix[row.id][d] = { cell: NA }; continue; }
    let r; try { r = row.run[d](); } catch (e) { r = { cell: "THREW", detail: e.message }; }
    matrix[row.id][d] = { cell: r.cell, modelled: !!r.modelled };
    if (r.modelled) { console.log(`NOTE ${row.id}.${d} ${row.name} -> ${r.cell} (m)  [${short(r.detail)}]`); continue; }
    let ok = r.cell === exp;
    if (ok && d === "PCMC" && row.pcmcRe && r.cell !== ACCEPTS) ok = row.pcmcRe.test(r.detail);
    // PCMC cells print the reason the code gave, so the record shows WHY, not just that it refused.
    check(`${row.id}.${d}`, `${row.name} -> ${exp}${d === "PCMC" ? `  [${short(r.detail)}]` : ""}`, ok, `got ${r.cell}: ${short(r.detail)}${d === "PCMC" && row.pcmcRe ? ` (expected reason ${row.pcmcRe})` : ""}`);
  }
}

// ============================================================================
// Matrix
// ============================================================================
const W = 11;
const cellText = (m) => m.cell + (m.modelled ? "(m)" : "");
console.log("\n=== differential matrix (rows = attacks, columns = designs; every cell computed unless marked (m)) ===");
console.log("REJECTS = artefact refused   ACCEPTS = attack succeeds   DETECTS = the design flags the artefact and names what it can   N/A = not expressible in that design");
console.log("(m) = modelled: a structural property of that baseline (it has no code path that could refuse), recorded for the matrix, not counted as a check");
console.log("claim = PCMC v0.2 claims to reject or detect this attack (no = documented residual)\n");
console.log("id   claim " + DESIGNS.map((d) => d.padEnd(W)).join("") + "attack");
for (const row of ROWS) console.log(row.id.padEnd(5) + (row.claim ? "yes" : "no ").padEnd(6) + DESIGNS.map((d) => cellText(matrix[row.id][d]).padEnd(W)).join("") + row.name);

// ============================================================================
// Final assertion + honest verdict
// ============================================================================
const claimed = ROWS.filter((r) => r.claim);
const broken = claimed.filter((r) => ![REJECTS, DETECTS].includes(matrix[r.id].PCMC.cell));
check("FINAL", `PCMC column rejects or detects every attack it claims to (${claimed.length} rows)`, broken.length === 0, broken.map((r) => `${r.id}=${matrix[r.id].PCMC.cell}`).join(", "));
const onlyPCMC = claimed.filter((r) => DESIGNS.filter((d) => d !== "PCMC").every((d) => [NA, ACCEPTS].includes(matrix[r.id][d].cell)));
const v01Also = claimed.filter((r) => [REJECTS, DETECTS].includes(matrix[r.id].V01.cell));
const modelledCells = ROWS.flatMap((r) => DESIGNS.filter((d) => matrix[r.id][d].modelled).map((d) => `${r.id}.${d}`));
console.log("\n--- honest verdict ---");
console.log(`Stopped by PCMC and ALSO by the v0.1 shape (not new in v0.2): ${v01Also.map((r) => r.id).join(", ")}`);
console.log(`Stopped or detected by PCMC and by NO baseline column (the v0.2 delta): ${onlyPCMC.map((r) => r.id).join(", ")}`);
console.log(`Documented residuals (PCMC accepts): ${ROWS.filter((r) => !r.claim).map((r) => r.id).join(", ")} — I6/I10 need the ratchet or the detector (measured in I7/I8/I11 and D1-D3); S5 has no answer in v0.2.`);
console.log(`RETRACTED v0.1 claim: row A9 "forward-secrecy" was hand-asserted CATCH for PCMC in the v0.1 table. S5 measures that both the v0.1 and the v0.2 seal open an archived envelope with the leaked long-term secret; src/seal.mjs documents the absence. No forward-secrecy claim is made here.`);
console.log(`Modelled cells (structural, not measured, not counted): ${modelledCells.join(", ")}. S4.V01 is environment-dependent (Node ${process.version}, DEP0182 ${NODE_SHORT_GCM_TAG ? "honoured" : "end-of-life"}).`);
console.log("Every mechanism behind the delta has prior art: anchor chain + rotation commitments (KERI), stateful witnesses +");
console.log("quorum intersection (C2SP/Agent Record witnesses), key-bound log-bound delegation (UCAN/biscuit), context-bound hybrid");
console.log("seal (HPKE). The delta is their COMPOSITION in one verifiable substrate; nothing here is a new primitive, and a cell");
console.log("proves only that this artefact was refused or detected by this code, not that the class is closed.");
console.log(`\n${fails === 0 ? `ALL ${checks} CHECKS PASS` : `${fails}/${checks} CHECKS FAILED`}`);
process.exit(fails ? 1 : 0);
