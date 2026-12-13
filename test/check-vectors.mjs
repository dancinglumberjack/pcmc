// =============================================================================
// PCMC v0.2 — test-vector CHECKER (design §6.6)                      test/check-vectors.mjs
// =============================================================================
// Re-verifies every file under test/vectors/ THROUGH THE PUBLIC API of src/pcmc.mjs and
// src/seal.mjs, from the JSON alone. Nothing is regenerated: seeds are used only where a vector
// says "this signature / key is reproducible from this seed", and the check is then equality.
//     node test/check-vectors.mjs [vectorsDir]
// Prints one PASS / FAIL / SKIP line per item, a summary, and exits 1 on any FAIL.
//
// WHAT THIS PROVES: that the implementation under ../src agrees, byte for byte and decision for
// decision, with the published vectors (hashes, signatures, canonical forms, refusal strings,
// authority decisions, detector verdicts, seal envelopes). Negative items prove that each listed
// rule FIRES on an input that violates only that rule; each has a positive control nearby.
// WHAT THIS DOES NOT PROVE: security of the protocol, completeness of the cases, or the behaviour
// of ../src on any input not listed. It also cannot prove that the vectors themselves are right:
// they were produced by the same reference (gen-vectors.mjs asserts hand-written expectations;
// verify_vectors.py re-derives the classical parts independently).
// PCMC is a composition of standardized primitives, not a new primitive, and not "unhackable".
// =============================================================================

import { readFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import {
  TAG, SCHEMA, jcs, parseCanonical, ub64Strict, b64, utf8, sha256, isId, isEdPub, isResource, covers, edKeypair, edSign, edVerify,
  mldsaKeypair, nextEpochKeyHash, genesisAnchor, entryPreimage, anchorHash, validateCommitting, verifyPins, verifyAnchor, verifyLog,
  makeAuthorizer, detectEquivocation,
} from "../src/pcmc.mjs";
import { SENDER_TAG, SEAL_LEN, sealContext, kemKeypair, deriveSealKey, open } from "../src/seal.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const DIR = process.argv[2] ? process.argv[2] : join(HERE, "vectors");
const hex = (u8) => Buffer.from(u8).toString("hex");
const unhex = (h) => new Uint8Array(Buffer.from(h, "hex"));
const clone = (v) => JSON.parse(JSON.stringify(v));
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const text = (name) => readFileSync(join(DIR, name), "utf8");
const load = (name) => JSON.parse(text(name));

let nPass = 0, nFail = 0, nSkip = 0;
const pass = (name) => { nPass++; console.log(`PASS  ${name}`); };
const fail = (name, detail) => { nFail++; console.log(`FAIL  ${name}${detail !== undefined ? "  -- " + detail : ""}`); };
const skip = (name, why) => { nSkip++; console.log(`SKIP  ${name}  -- ${why}`); };
const check = (name, cond, detail) => (cond ? pass(name) : fail(name, detail));
function section(title) { console.log(`\n== ${title} ==`); }
function guarded(name, fn) { try { fn(); } catch (e) { fail(name, "threw: " + (e && e.stack ? e.stack.split("\n").slice(0, 2).join(" | ") : e)); } }

// ---------- jcs.json ----------
section("jcs.json (RFC 8785 / §1.1)");
guarded("jcs", () => {
  const J = load("jcs.json");
  for (const it of J.items) {
    const name = `jcs ${it.name}`;
    const pc = parseCanonical(it.inputText);
    if (it.jcs !== null) {
      let parsed; try { parsed = JSON.parse(it.inputText); } catch (e) { fail(name, "inputText does not parse: " + e.message); continue; }
      let got; try { got = jcs(parsed); } catch (e) { fail(name, "jcs threw: " + e.message); continue; }
      if (got !== it.jcs) { fail(name, `jcs ${JSON.stringify(got)} != ${JSON.stringify(it.jcs)}`); continue; }
      if ((pc !== null) !== it.parseCanonicalAccepts) { fail(name, `parseCanonical accepts=${pc !== null}, expected ${it.parseCanonicalAccepts}`); continue; }
      if (pc !== null && jcs(pc) !== it.inputText) { fail(name, "canonical text does not round-trip"); continue; }
      pass(name);
    } else {
      // reject: parseCanonical must refuse; jcs over a lenient JSON.parse result must throw or differ from the input
      if (pc !== null) { fail(name, "parseCanonical ACCEPTED a reject case: " + JSON.stringify(pc)); continue; }
      pass(name);
    }
  }
});

// ---------- b64.json ----------
section("b64.json (§1.2)");
guarded("b64", () => {
  for (const it of load("b64.json").items) {
    const u = ub64Strict(it.input), name = `b64 ${JSON.stringify(it.input).slice(0, 50)}`;
    if (it.accept) check(name, u !== null && hex(u) === it.decodedHex, u === null ? "rejected" : `decoded ${hex(u)}`);
    else check(name, u === null, "accepted");
  }
});

// ---------- ids.json ----------
section("ids.json (§1.3 / §4.3)");
guarded("ids", () => {
  const I = load("ids.json");
  const pinsN1 = load("log-vector-1/pins.json").n1;
  for (const it of I.ids) check(`isId ${JSON.stringify(it.value).slice(0, 40)}`, isId(it.value) === it.isId);
  for (const it of I.agentIds.items) {
    const p = clone(pinsN1); p.agentPubs = {}; p.agentPubs[it.value] = pinsN1.nodeEdPub;
    const r = verifyPins(p);
    check(`agentId ${JSON.stringify(it.value).slice(0, 40)}`, r.ok === it.validAgentId && (r.ok || r.why === "pins: bad agentPubs"), JSON.stringify(r));
  }
  for (const it of I.resources) check(`resource ${JSON.stringify(it.value).slice(0, 40)}`, isResource(it.value) === it.query && isResource(it.value, { allowWildcard: true }) === it.rootGrant);
  for (const it of I.covers) check(`covers(${it.child}, ${it.parent})`, covers(it.child, it.parent) === it.covers);
});

// ---------- keys.json ----------
section("keys.json (§1.6 / §5.1)");
guarded("keys", () => {
  const K = load("keys.json");
  for (const k of K.ed25519) {
    const kp = edKeypair(unhex(k.seedHex));
    check(`ed25519 ${k.name} public key from seed`, kp.pubB64 === k.pubB64 && hex(ub64Strict(k.pubB64)) === k.pubHex && ub64Strict(k.pubB64).length === k.pubLen);
    if (k.signatureOfEmptyMessageHex) check(`ed25519 ${k.name} RFC 8032 signature of the empty message`, hex(ub64Strict(edSign(kp.priv, ""))) === k.signatureOfEmptyMessageHex);
  }
  for (const k of K.mldsa65) {
    const kp = mldsaKeypair(unhex(k.seedHex));
    check(`ml-dsa-65 ${k.name} public key from seed`, kp.pubB64 === k.pubB64 && hex(ub64Strict(k.pubB64)) === k.pubHex && sha256(ub64Strict(k.pubB64)) === k.pubSha256 && ub64Strict(k.pubB64).length === k.pubLen);
  }
  const R = K.sealRecipient, rk = kemKeypair({ mlkemSeed: unhex(R.mlkemSeedHex), xPriv: unhex(R.xPrivHex) });
  const raw = ub64Strict(rk.pubB64);
  check("seal recipient key from seeds", rk.pubB64 === R.pubB64 && raw.length === R.pubLen && hex(raw.subarray(0, R.mlkemPubLen)) === R.mlkemPubHex && hex(raw.subarray(R.mlkemPubLen)) === R.xPubHex);
  for (const it of K.edPubValidity.items) check(`isEdPub ${it.name}`, isEdPub(it.pubB64) === it.isEdPub && (it.pubB64 === b64(unhex(it.pubHex)) || it.name.startsWith("base64url")), `isEdPub=${isEdPub(it.pubB64)}`);
});

// ---------- entry-hash.json ----------
section("entry-hash.json (§2.1)");
guarded("entry-hash", () => {
  for (const it of load("entry-hash.json").items) {
    const pre = entryPreimage(it.run, it.node, it.prevHash, it.seq, it.type, it.bodyJson);
    const kp = edKeypair(unhex(it.nodeEdSeedHex));
    check(`entry ${it.name} preimage`, pre === it.preimage && hex(utf8(pre)) === it.preimageUtf8Hex);
    check(`entry ${it.name} hash`, sha256(pre) === it.hashHex);
    check(`entry ${it.name} signature verifies`, it.edSigMessage === TAG.entrySig + it.hashHex && edVerify(it.nodeEdPubB64, it.edSigMessage, it.edSig));
    check(`entry ${it.name} signature reproduced from the seed`, kp.pubB64 === it.nodeEdPubB64 && edSign(kp.priv, it.edSigMessage) === it.edSig);
    check(`entry ${it.name} bodyJson canonical`, parseCanonical(it.bodyJson) !== null);
  }
});

// ---------- anchor-hash.json ----------
section("anchor-hash.json (§2.2 / §2.3 / §2.6)");
guarded("anchor-hash", () => {
  const A = load("anchor-hash.json");
  let prev = A.genesisAnchor;
  for (const a of A.anchors) {
    const c = validateCommitting(a.cstr);
    check(`anchor ${a.name} committing valid`, !c.why, c.why);
    check(`anchor ${a.name} anchorHash`, anchorHash(a.cstr) === a.anchorHash && a.anchorHash === sha256(TAG.anchorHash + a.cstr));
    check(`anchor ${a.name} chains from ${prev === A.genesisAnchor ? "genesis" : "the previous anchor"}`, a.prevAnchorHashInCstr === prev && JSON.parse(a.cstr).prevAnchorHash === prev);
    prev = a.anchorHash;
  }
  for (const c of A.commitments) check(`commitment ${c.nextEpochKeyHash.slice(0, 12)}`, nextEpochKeyHash(c.mldsaPubB64) === c.nextEpochKeyHash && sha256(ub64Strict(c.mldsaPubB64)) === c.mldsaPubSha256);
});

// ---------- log-vector-1 ----------
section("log-vector-1 (§2.4 / §2.5 / §2.6 and mutations)");
function parsePath(path) { const toks = []; const re = /\[(\d+)\]|\.([^.\[]+)/g; let m, consumed = 0; while ((m = re.exec(path))) { if (m.index !== consumed) throw new Error("path syntax: " + path); consumed = re.lastIndex; toks.push(m[1] !== undefined ? Number(m[1]) : m[2]); } if (consumed !== path.length) throw new Error("path syntax: " + path); return toks; }
function applyOps(ops, texts) {
  const t = { ...texts };
  for (const op of ops) if (op.op === "fileText") {
    const n = t[op.file].split(op.find).length - 1;
    if (n !== op.occurrencesInFile) throw new Error(`fileText: ${n} occurrences of ${JSON.stringify(op.find)} in ${op.file}, vector says ${op.occurrencesInFile}`);
    let s = t[op.file], idx = -1; for (let k = 0; k < op.occurrence; k++) idx = s.indexOf(op.find, idx + 1);
    t[op.file] = s.slice(0, idx) + op.replace + s.slice(idx + op.find.length);
  }
  const v = { entries: JSON.parse(t.entries).n1, anchors: JSON.parse(t.anchors).n1, pins: JSON.parse(t.pins).n1 };
  for (const op of ops) {
    if (op.op === "fileText") continue;
    if (op.op === "truncate") { v[op.target].length = op.length; continue; }
    const toks = parsePath(op.path);
    if (toks.length === 0) { if (op.op !== "set") throw new Error("root path needs set"); v[op.target] = clone(op.value); continue; }
    let cur = v[op.target]; for (const k of toks.slice(0, -1)) cur = cur[k];
    const last = toks[toks.length - 1];
    if (op.op === "set") cur[last] = clone(op.value);
    else if (op.op === "delete") { if (Array.isArray(cur)) cur.splice(last, 1); else delete cur[last]; }
    else if (op.op === "insert") cur.splice(last, 0, clone(op.value));
    else if (op.op === "replaceText") { if (typeof cur[last] !== "string" || !cur[last].includes(op.find)) throw new Error("replaceText target"); cur[last] = cur[last].replace(op.find, op.replace); }
    else throw new Error("unknown op " + op.op);
  }
  return v;
}
guarded("log-vector-1", () => {
  const texts = { pins: text("log-vector-1/pins.json"), entries: text("log-vector-1/entries.json"), anchors: text("log-vector-1/anchors.json") };
  const P = JSON.parse(texts.pins), E = JSON.parse(texts.entries), AN = JSON.parse(texts.anchors);
  const M = load("log-vector-1/mutations.json");
  const r1 = verifyLog(E.n1, AN.n1, P.n1), r2 = verifyLog(E.n2, AN.n2, P.n2);
  const b = M.baseline;
  check("n1 verifies with the published result", r1.ok && same(r1.head, b.head) && r1.epoch === b.epoch && r1.pendingRotation === b.pendingRotation && r1.lastAnchorHash === b.lastAnchorHash, JSON.stringify(r1));
  check("n2 verifies with the published result", r2.ok && same(r2.head, b.n2.head) && r2.epoch === b.n2.epoch && r2.pendingRotation === b.n2.pendingRotation && r2.lastAnchorHash === b.n2.lastAnchorHash, JSON.stringify(r2));
  check("n1 anchors chain and bind to entries", AN.n1.every((a, i) => { const c = JSON.parse(a.cstr); return c.prevAnchorHash === (i === 0 ? genesisAnchor(P.n1.run, P.n1.nodeId) : anchorHash(AN.n1[i - 1].cstr)) && E.n1[c.seq - 1].hashHex === c.headHash; }));
  // standalone verifyAnchor and the module-private context (red-team L2-04)
  check("verifyAnchor standalone: epoch-1 anchor under pinned key", verifyAnchor(AN.n1[0], P.n1).ok);
  const vA3 = verifyAnchor(AN.n1[2], P.n1);
  check("verifyAnchor standalone: epoch-2 anchor refused without a pin", !vA3.ok && vA3.why === "epoch 2 key not pinned", JSON.stringify(vA3));
  const ep2 = JSON.parse(AN.n1[2].cstr).mldsaPub;
  const vCtx = verifyAnchor(AN.n1[2], P.n1, { expectedMldsaPub: ep2, prevAnchorHash: anchorHash(AN.n1[1].cstr), pinsChecked: true });
  check("verifyAnchor ignores a caller-supplied context (no epoch-key substitution, pins always verified)", !vCtx.ok && vCtx.why === "epoch 2 key not pinned", JSON.stringify(vCtx));
  const badPins = { ...clone(P.n1), k: 0 };
  check("verifyAnchor verifies pins on every call", !verifyAnchor(AN.n1[0], badPins, { pinsChecked: true }).ok);
  for (const m of M.mutations) {
    const name = `${m.id} ${m.title}`;
    let v; try { v = applyOps(m.ops, texts); } catch (e) { fail(name, e.message); continue; }
    const res = verifyLog(v.entries, v.anchors, v.pins);
    const exp = m.expected.mayDiffer ? m.expected.node : m.expected;
    const ok = exp.ok ? res.ok === true : (res.ok === false && Array.isArray(res.why) && new RegExp(exp.whyRegex).test(res.why[0]));
    check(name + (m.expected.mayDiffer ? "  [MAY differ: node branch]" : ""), ok, `got ${JSON.stringify(res.ok ? "ok" : res.why)} expected ${exp.ok ? "ok" : "/" + exp.whyRegex + "/"}`);
  }
});

// ---------- grant-sig.json ----------
section("grant-sig.json (§4.2 / §4.5 / §4.7)");
guarded("grant-sig", () => {
  const G = load("grant-sig.json");
  for (const g of G.grants) {
    const parsed = parseCanonical(g.grantJson, SCHEMA.grant);
    const kp = edKeypair(unhex(g.issuerSeedHex));
    check(`grant ${g.name} canonical fields`, parsed !== null && same(parsed, g.fields) && g.preimage === TAG.grant + g.grantJson && g.bodyJson === jcs({ grantJson: g.grantJson, issuerSig: g.issuerSig }));
    check(`grant ${g.name} issuer signature verifies`, edVerify(g.issuerPubB64, g.preimage, g.issuerSig));
    check(`grant ${g.name} signature reproduced from the seed`, kp.pubB64 === g.issuerPubB64 && edSign(kp.priv, g.preimage) === g.issuerSig);
  }
  for (const r of G.revokes) {
    const parsed = parseCanonical(r.revokeJson, SCHEMA.revoke);
    const kp = edKeypair(unhex(r.revokerSeedHex));
    check(`revoke ${r.name} canonical fields`, parsed !== null && same(parsed, r.fields) && r.preimage === TAG.revoke + r.revokeJson && r.bodyJson === jcs({ revokeJson: r.revokeJson, revokerSig: r.revokerSig }));
    check(`revoke ${r.name} signature by the recorded signer`, kp.pubB64 === r.revokerPubB64 && edSign(kp.priv, r.preimage) === r.revokerSig && edVerify(r.revokerPubB64, r.preimage, r.revokerSig));
  }
  for (const q of G.authzRequests) {
    const kp = edKeypair(unhex(q.callerSeedHex));
    check(`authz request ${q.name} signature`, q.preimage === TAG.authz + q.requestJson && edVerify(q.callerPubB64, q.preimage, q.sigB64) && kp.pubB64 === q.callerPubB64 && edSign(kp.priv, q.preimage) === q.sigB64);
  }
  for (const n of G.negatives) check(`grant-sig negative ${n.name}`, edVerify(n.verifyUnderPubB64, n.preimage, n.issuerSig) === n.verifies);
});

// ---------- authz.json ----------
section("authz.json (§4)");
const asGot = (r) => (r.allow ? { allow: true, why: r.why, chain: r.chain } : { allow: false, why: r.why });
guarded("authz", () => {
  const Z = load("authz.json");
  const n3 = Z.n3;
  const rl = verifyLog(n3.entries, n3.anchors, n3.pins);
  check("n3 log verifies", rl.ok && same(rl.head, n3.verifyLog.head) && rl.epoch === n3.verifyLog.epoch, JSON.stringify(rl.why));
  const az = makeAuthorizer(n3.entries, n3.pins);
  check("n3 warnings exactly as expected (§4.4 order)", same(az.warnings, n3.expectedWarnings), `got ${JSON.stringify(az.warnings)}`);
  for (const rec of n3.records) if (rec.expectedWarning) check(`n3 record @${rec.seq} ${rec.title}`, az.warnings.includes(rec.expectedWarning));
  check("n3 live grants", same([...az.grants.keys()], n3.expectedGrants), JSON.stringify([...az.grants.keys()]));
  check("n3 voided grants", jcs(Object.fromEntries(az.voided)) === jcs(n3.expectedVoided), jcs(Object.fromEntries(az.voided)));
  check("n3 revoked set", same([...az.revoked].sort(), n3.expectedRevokedSorted), JSON.stringify([...az.revoked]));
  for (const t of n3.tuples) { const got = asGot(az.authorize(t.capId, t.resource, t.scope, t.caller)); check(`n3 authorize(${t.capId}, ${t.resource}, ${t.scope}, ${t.caller})`, same(got, t.expected), `got ${JSON.stringify(got)} expected ${JSON.stringify(t.expected)}`); }
  // §4.9 CLAIM invariance, differential
  const azNC = makeAuthorizer(n3.entries.filter((e) => e.type !== "CLAIM"), n3.pins);
  check("n3 CLAIM invariance: warnings identical without CLAIMs", same(azNC.warnings, az.warnings));
  check("n3 CLAIM invariance: every tuple identical without CLAIMs", n3.tuples.every((t) => same(asGot(azNC.authorize(t.capId, t.resource, t.scope, t.caller)), asGot(az.authorize(t.capId, t.resource, t.scope, t.caller)))));
  // §4.7 signed requests
  const shared = new Set();
  const azShared = makeAuthorizer(n3.entries, n3.pins, { replayCache: shared }), azNone = makeAuthorizer(n3.entries, n3.pins);
  for (const s of n3.signedRequests.sequence) {
    const a = s.replayCache === "shared" ? azShared : s.replayCache === "none" ? azNone : makeAuthorizer(n3.entries, n3.pins, { replayCache: new Set() });
    const got = asGot(a.authorizeSigned(s.requestJson, s.sigB64));
    check(`n3 signed ${s.name} [${s.replayCache}]`, same(got, s.expected), `got ${JSON.stringify(got)} expected ${JSON.stringify(s.expected)}`);
  }
  // log-vector-1 n1
  const P = load("log-vector-1/pins.json"), E = load("log-vector-1/entries.json");
  const az1 = makeAuthorizer(E.n1, P.n1);
  check("log-vector-1 n1 warnings", same(az1.warnings, Z.logVector1.expectedWarnings), JSON.stringify(az1.warnings));
  for (const t of Z.logVector1.tuples) { const got = asGot(az1.authorize(t.capId, t.resource, t.scope, t.caller)); check(`n1 authorize(${t.capId}, ${t.resource}, ${t.scope}, ${t.caller})`, same(got, t.expected), `got ${JSON.stringify(got)}`); }
});

// ---------- detector.json ----------
section("detector.json (§3.4)");
const forkKey = (f) => jcs({ kind: f.kind, witnessId: f.witnessId ?? null, reason: f.reason, seq: f.seq ?? null, pair: [0, 1].map((i) => ({ anchorHash: f.anchorHashes[i], seq: f.seqs[i], head: f.heads[i] })).sort((x, y) => (x.anchorHash < y.anchorHash ? -1 : 1)) });
const forkSet = (fs) => [...new Set(fs.map(forkKey))].sort();
guarded("detector", () => {
  const D = load("detector.json");
  for (const c of D.cases) {
    const anchors = [...c.anchors.map((n) => clone(D.artefacts[n])), ...clone(c.extraAnchors ?? [])];
    const res = detectEquivocation(anchors, clone(D.pins[c.pins]), c.logs.map((n) => clone(D.logs[n])));
    const ok = res.fork === c.expected.fork && same(forkSet(res.forks), forkSet(c.expected.forks)) && (!c.expectedWhy || res.why === c.expectedWhy);
    check(`detector ${c.name}`, ok, `got fork=${res.fork} ${res.forks.length} report(s) ${JSON.stringify(forkSet(res.forks))}`);
  }
});

// ---------- seal.json ----------
section("seal.json (§5)");
guarded("seal", () => {
  const S = load("seal.json");
  const R = S.recipient;
  const secret = kemKeypair({ mlkemSeed: unhex(R.mlkemSeedHex), xPriv: unhex(R.xPrivHex) });
  check("seal recipient rebuilt from seeds", secret.pubB64 === R.pubB64);
  const stripSig = ({ senderSig, ...rest }) => rest;
  for (const v of S.vectors) {
    const env = v.envelope, aad = unhex(v.aadHex);
    const ctx = sealContext(aad, v.senderId);
    check(`seal ${v.name} context bytes`, hex(ctx) === v.contextHex);
    check(`seal ${v.name} envelope field lengths`, ub64Strict(env.ct).length === SEAL_LEN.mlkemCt && ub64Strict(env.epk).length === SEAL_LEN.xPub && ub64Strict(env.iv).length === SEAL_LEN.iv && ub64Strict(env.tag).length === SEAL_LEN.tag && hex(ub64Strict(env.epk)) === v.epkHex && hex(ub64Strict(env.iv)) === v.ivHex);
    const ikm = Buffer.concat([unhex(v.ssMHex), unhex(v.ssXHex), ub64Strict(env.ct), ub64Strict(env.epk), unhex(R.xPubHex), unhex(R.mlkemPubHex)].map((x) => Buffer.from(x)));
    const key = deriveSealKey({ ssM: unhex(v.ssMHex), ssX: unhex(v.ssXHex), ctM: ub64Strict(env.ct), epk: ub64Strict(env.epk), xPub: unhex(R.xPubHex), mlkemPub: unhex(R.mlkemPubHex), context: ctx });
    check(`seal ${v.name} HKDF key from the published secrets`, hex(ikm) === v.ikmHex && hex(key) === v.keyHex);
    if (v.senderId) check(`seal ${v.name} sender signature`, v.senderSigMessage === SENDER_TAG + jcs(stripSig(env)) && env.senderId === v.senderId && edVerify(v.senderPubB64, v.senderSigMessage, env.senderSig));
    let pt; try { pt = open(secret.secret, env, aad, v.senderId ? { expectedSender: { id: v.senderId, pubB64: v.senderPubB64 } } : {}); } catch (e) { fail(`seal ${v.name} open`, e.message); continue; }
    check(`seal ${v.name} open -> plaintext`, hex(pt) === v.plaintextHex, hex(pt));
  }
  for (const d of S.decryptOnly) {
    let pt; try { pt = open(secret.secret, d.envelope, unhex(d.aadHex), d.expectedSender ? { expectedSender: d.expectedSender } : {}); } catch (e) { fail(`seal decrypt-only ${d.name}`, e.message); continue; }
    check(`seal decrypt-only ${d.name}`, hex(pt) === d.expectedPlaintextHex, hex(pt));
  }
  const secret2 = kemKeypair({ mlkemSeed: unhex(S.recipient2.mlkemSeedHex), xPriv: unhex(S.recipient2.xPrivHex) });
  check("seal recipient-2 rebuilt from seeds", secret2.pubB64 === S.recipient2.pubB64);
  for (const n of S.negatives) {
    const aad = n.aadHex !== undefined ? unhex(n.aadHex) : n.aadInvalidValue;
    const sec = n.recipient ? secret2.secret : secret.secret;
    let threw = null, got;
    try { got = open(sec, n.envelope, aad, n.expectedSender ? { expectedSender: n.expectedSender } : {}); } catch (e) { threw = e.message; }
    check(`seal negative ${n.name}`, threw !== null && new RegExp(n.errorRegex).test(threw), threw === null ? `returned plaintext ${hex(got)}` : `threw ${JSON.stringify(threw)}, expected /${n.errorRegex}/`);
  }
});

// ---------- VECTORS.md digests ----------
section("VECTORS.md file digests");
guarded("digests", () => {
  const md = text("VECTORS.md");
  const rows = [...md.matchAll(/^\| `([^`]+)` \| `([0-9a-f]{64})` \| (\d+) \|$/gm)];
  check("VECTORS.md lists digests", rows.length >= 14, `${rows.length} rows`);
  for (const [, name, digest, bytes] of rows) {
    if (!existsSync(join(DIR, name))) { fail(`digest ${name}`, "file missing"); continue; }
    const t = text(name);
    check(`digest ${name}`, sha256(t) === digest && Buffer.byteLength(t, "utf8") === Number(bytes), sha256(t));
  }
});

console.log(`\ncheck-vectors: PASS ${nPass}  FAIL ${nFail}  SKIP ${nSkip}  (vectors: ${DIR})`);
if (nFail > 0) { console.log("check-vectors: FAILED"); process.exit(1); }
console.log("check-vectors: all checks passed. This proves agreement with the published vectors on the listed cases and nothing more.");
