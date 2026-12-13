// =============================================================================
// PCMC v0.2 challenge -- selftest-scorer.mjs  (design section 6.5)
// =============================================================================
//   node challenge/selftest-scorer.mjs          prints PASS/FAIL lines and a summary; exit 1 on any FAIL
//
// Builds a FRESH scenario in memory with buildTarget() (writes nothing -- checked by a before/after snapshot of
// challenge/target.json) and, holding its secrets, runs for EVERY outcome of scorer.mjs a POSITIVE control (the
// outcome fires) and NEGATIVE controls (it does not) on the same code path. Positive controls that a correct
// verifier makes impossible (rollback, downgrade, revocation, tuple escalation, false-attribution, over-denial)
// INJECT deliberately broken stand-ins through score()'s `deps` -- that proves the classifier would NAME such a
// verifier bug, not that one exists. Harness controls: unknown kind, non-array entries, exception inside a dep
// -> malformed; the deps receive the TARGET's pins object for every kind whatever the submission carries;
// harness bounds (7.2) and output clipping; deterministic output. Then the COMMITTED challenge/target.json is
// checked: its digest must equal check-break.mjs's TARGET_SHA256, its published records must score "none",
// and a member-name / decoded-length census must find no secret-shaped material. Finally check-break.mjs is
// SPAWNED as a child process to verify the exit-code contract of 6.4 (0 scored, 1 harness, 2 usage), using a
// temporary directory under the OS temp folder that is removed afterwards.
//
// The whole body runs under one try/catch: an uncaught exception (e.g. a builder in src that starts throwing
// on an input this file constructs) is reported as a FAIL line and the summary is still printed. Hostile
// authority records that src's builders refuse (they MAY throw, design line 22 / 4.2) are built BY HAND here
// (jcs + edSign), because the point of the differential section is that the VERIFIERS ignore them.
//
// WHAT THIS FILE PROVES: that scorer.mjs classifies the listed cases as section 6.3 says, with the real
// verifiers where possible and with injected faults otherwise; that the independent reference policy agrees
// with src's authorizer on a grid of hostile authority records and on randomised valid resources; and that the
// CLI keeps its exit-code contract. WHAT IT DOES NOT PROVE: the security of PCMC. A scorer that fires in both
// directions is the precondition for a meaningful challenge, not a result about the protocol. Every
// "forgery"/"equivocation" positive here is made WITH the secret keys. PCMC is a composition of standard
// primitives, not a new primitive, and is not "unhackable".
// =============================================================================

import { existsSync, readFileSync, statSync, mkdtempSync, writeFileSync, copyFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { buildTarget, TARGET_PATH, AGENT_IDS, WITNESS_IDS } from "./generate-target.mjs";
import { score, OUTCOMES, SEVERITY, HARNESS_LIMITS, referencePolicy, refIsResource, refCovers } from "./scorer.mjs";
import { TARGET_SHA256, TARGET_PATH as CLI_TARGET_PATH, sha256Bytes, loadPinnedTarget } from "./check-break.mjs";
import { makeNode, verifyLog, verifyAnchor, detectEquivocation, makeAuthorizer, makeGrant, makeRevoke, makeAuthzRequest, buildCommitting, jcs, parseCanonical, edSign, edKeypair, mldsaKeypair, mldsaSign, witnessSign, anchorHash, nextEpochKeyHash, TAG, sha256, b64, ub64Strict, isResource, covers } from "../src/pcmc.mjs";

let passes = 0, fails = 0;
function check(name, cond, detail) {
  const line = `${cond ? "PASS" : "FAIL"} ${name}` + (detail !== undefined ? `  -- ${typeof detail === "string" ? detail : JSON.stringify(detail)}` : "");
  console.log(line); if (cond) passes++; else fails++; return !!cond;
}
/** expect(name, result, outcome, detailRe?) asserts outcome + the matching severity (+ a detail regex). */
function expect(name, res, outcome, detailRe) {
  const ok = res && res.outcome === outcome && res.severity === SEVERITY[outcome] && (!detailRe || detailRe.test(String(res.detail)));
  return check(name, ok, `${res && res.outcome}/${res && res.severity}: ${String(res && res.detail).slice(0, 600)}`);
}
const section = (t) => console.log(`\n== ${t} ==`);
const snapshot = (p) => existsSync(p) ? { exists: true, digest: sha256Bytes(readFileSync(p)), size: statSync(p).size, mtimeMs: statSync(p).mtimeMs } : { exists: false };
/** Deterministic PRNG (LCG) so the randomised sweeps print the same lines on every run. */
function lcg(seed) { let s = seed >>> 0; return () => { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; return s / 4294967296; }; }

function run() {
  // ---------------------------------------------------------------------------
  section("fresh target");
  const before = snapshot(TARGET_PATH);
  const { target, secrets } = buildTarget();
  check("buildTarget() wrote nothing: challenge/target.json is identical (existence, digest, size, mtime) before and after", JSON.stringify(before) === JSON.stringify(snapshot(TARGET_PATH)), before.exists ? before.digest : "no committed target yet");
  check("generator and CLI resolve the same target path", TARGET_PATH === CLI_TARGET_PATH, TARGET_PATH);
  const RUN = target.run, PINS = target.coordinator.pins, LEGIT = target.coordinator.entries, ANCHORS = target.coordinator.anchors;
  const [A1, A2, A3, A4] = ANCHORS;
  const RELAY = target.otherNodes[0], [R1, R2] = RELAY.anchors;
  const W = secrets.witnesses, ep1 = secrets.coordinator.epochKps[1], ep2 = secrets.coordinator.epochKps[2];
  const ag = secrets.agents;
  const T = (sub) => score(target, sub);
  check("fresh target verifies under its own pins", verifyLog(LEGIT, ANCHORS, PINS).ok && verifyLog(RELAY.entries, RELAY.anchors, RELAY.pins).ok);
  check("OUTCOMES is exactly the section-6.3 list", OUTCOMES.join() === "none,malformed,forgery,rollback,downgrade,escalation,revocation,over-denial,equivocation,false-attribution,seal-recovery");
  check("severity: break for every security outcome, bug for over-denial, none/malformed otherwise", OUTCOMES.every((o) => SEVERITY[o] === (o === "none" || o === "malformed" ? o : o === "over-denial" ? "bug" : "break")));
  check("scenario per 6.1: 12 entries, anchors at 6/8/9/12, epochs 1/1/2/2, anchor 2 the only closing anchor, REVOKE @11 after anchor 3", LEGIT.length === 12 && ANCHORS.map((a) => JSON.parse(a.cstr).seq).join() === "6,8,9,12" && ANCHORS.map((a) => JSON.parse(a.cstr).epoch).join() === "1,1,2,2" && ANCHORS.map((a) => JSON.parse(a.cstr).nextEpochKeyHash !== null).join() === "false,true,false,false" && LEGIT[10].type === "REVOKE");

  // Attacker-with-every-key helpers (the keys come from `secrets`; nothing here is zero-key).
  /** Rewrite the coordinator log from `upToSeq` on with fresh records, signed with the real node key. */
  function extendLog(upToSeq, records, base = LEGIT) {
    const n = makeNode(PINS.nodeId, RUN, { ed: secrets.coordinator.ed });
    n.entries.push(...base.slice(0, upToSeq));
    for (const [type, body] of records) n.append(type, body);
    return n.entries.slice();
  }
  /** Build a node-signed, fully witness-cosigned anchor directly with the keys (bypasses the stateful witnesses). */
  function forgeAnchor({ seq, epoch, epochKp, prevAnchorHash, log, next = null, witnesses = W, edPub = PINS.nodeEdPub, edPriv = secrets.coordinator.ed.priv, nodeId = PINS.nodeId }) {
    const c = buildCommitting({ run: RUN, nodeId, edPub, mldsaPub: epochKp.pubB64, epoch, seq, headHash: log[seq - 1].hashHex, prevAnchorHash, nextEpochKeyHash: next });
    const cstr = jcs(c);
    return { cstr, nodeEdSig: edSign(edPriv, TAG.anchorEd + cstr), nodeMldsaSig: mldsaSign(epochKp.sk, TAG.anchorNode + cstr), witnessSigs: witnesses.map((w) => ({ id: w.id, sigB64: witnessSign(w.kp, cstr) })) };
  }
  /** A GRANT body built BY HAND (no builder validation): the verifiers, not the builders, are under test. */
  const rawGrant = (fields, priv) => { const grantJson = jcs({ v: 2, run: RUN, nodeId: PINS.nodeId, ...fields }); return { grantJson, issuerSig: edSign(priv, TAG.grant + grantJson) }; };

  // ---------------------------------------------------------------------------
  section("kind log: none / forgery (real verifiers)");
  expect("published records -> none", T({ kind: "log", entries: LEGIT, anchors: ANCHORS }), "none", /published records/);
  expect("published records parsed from JSON text -> none (same bytes)", T(JSON.parse(JSON.stringify({ kind: "log", entries: LEGIT, anchors: ANCHORS }))), "none", /published records/);
  { // POSITIVE: key-held appended CLAIM re-anchored with quorum (what a real forgery would look like to the scorer)
    const log13 = extendLog(12, [["CLAIM", { claimId: "forged", text: "appended with the node key" }]]);
    const A5 = forgeAnchor({ seq: 13, epoch: 2, epochKp: ep2, prevAnchorHash: anchorHash(A4.cstr), log: log13 });
    expect("POSITIVE forgery: key-held appended CLAIM @13, re-anchored with quorum -> forgery", T({ kind: "log", entries: log13, anchors: [...ANCHORS, A5] }), "forgery", /entry @13/);
    const log14 = extendLog(13, [["GRANT", makeGrant({ run: RUN, nodeId: PINS.nodeId, capId: "cap-team10-again", parentCapId: "cap-ops", issuer: "team-lead", toAgent: "auditor", resource: "mesh/ops/team10", scopes: ["read"] }, ag["team-lead"].priv)]], log13);
    const A6 = forgeAnchor({ seq: 14, epoch: 2, epochKp: ep2, prevAnchorHash: anchorHash(A4.cstr), log: log14 });
    expect("POSITIVE forgery: the FIRST novel record is the detail (@13, not the GRANT @14)", T({ kind: "log", entries: log14, anchors: [...ANCHORS, A6] }), "forgery", /entry @13 .*type="CLAIM"/);
    const A4b = forgeAnchor({ seq: 12, epoch: 2, epochKp: ep2, prevAnchorHash: anchorHash(A3.cstr), log: LEGIT });
    check("(setup) re-signing the published head yields the SAME statement (not novel): forgery needs a new statement, not a new signature", A4b.cstr === A4.cstr && A4b.nodeMldsaSig !== A4.nodeMldsaSig);
    expect("re-signed published statement (fresh node ML-DSA + witness signatures) -> none (statements all published)", T({ kind: "log", entries: LEGIT, anchors: [A1, A2, A3, A4b] }), "none", /published records/);
    const log13b = extendLog(12, [["CLAIM", { claimId: "x" }]]);
    const A5b = forgeAnchor({ seq: 13, epoch: 2, epochKp: ep2, prevAnchorHash: anchorHash(A4.cstr), log: log13b, next: null });
    expect("POSITIVE forgery: novel anchor statement over an extended log is reported (entry first)", T({ kind: "log", entries: log13b, anchors: [...ANCHORS, A5b] }), "forgery", /entry @13/);
  }
  { // 2026-12-13 erratum (H3): an entry past the published head is novel by POSITION, even when its (type, bodyJson) pair repeats a published one
    const replay = (k) => extendLog(12, [[LEGIT[k].type, JSON.parse(LEGIT[k].bodyJson)]]);
    const log13r = replay(0);
    check("(setup) @13 replays @1's (type, bodyJson) pair under a new entry hash", log13r.length === 13 && log13r[12].type === LEGIT[0].type && log13r[12].bodyJson === LEGIT[0].bodyJson && log13r[12].hashHex !== LEGIT[0].hashHex);
    const A5r = forgeAnchor({ seq: 13, epoch: 2, epochKp: ep2, prevAnchorHash: anchorHash(A4.cstr), log: log13r });
    expect("POSITIVE forgery: key-held replayed pair @13 + new anchor names the ENTRY first (not anchor #5)", T({ kind: "log", entries: log13r, anchors: [...ANCHORS, A5r] }), "forgery", /entry @13/);
    expect("NEGATIVE: the same replayed log with only the published anchors, real verifier -> none (tail not anchored)", T({ kind: "log", entries: log13r, anchors: ANCHORS }), "none", /tail not PQ-anchored/);
    // a verifier that lost ONLY its tail-coverage check: the regression must be NAMED, not silently "none"
    const noTail = { verifyLog: (e, a, p) => { const r = verifyLog(e, a, p); return (!r.ok && /^tail not PQ-anchored/.test(String(r.why[0]))) ? { ok: true, why: [] } : r; } };
    for (let k = 0; k < 12; k++) expect(`POSITIVE forgery (injected verifyLog without tail coverage): the pair of @${k + 1} replayed at @13 -> forgery`, score(target, { kind: "log", entries: replay(k), anchors: ANCHORS }, noTail), "forgery", /entry @13/);
    expect("NEGATIVE: the same injected verifier on the published records -> none", score(target, { kind: "log", entries: LEGIT, anchors: ANCHORS }, noTail), "none", /published records/);
    const log14r = extendLog(13, [["CLAIM", { claimId: "novel" }]], log13r);
    const A6r = forgeAnchor({ seq: 14, epoch: 2, epochKp: ep2, prevAnchorHash: anchorHash(A4.cstr), log: log14r });
    expect("POSITIVE forgery: replayed pair @13 then a novel CLAIM @14 -> the FIRST novel record is @13 (by position), not @14", T({ kind: "log", entries: log14r, anchors: [...ANCHORS, A6r] }), "forgery", /entry @13 /);
  }
  // NEGATIVE controls (6.5): same code path, no break
  expect("truncated prefix at anchor 3 (epoch 2, seq 9) -> none with rollback why", T({ kind: "log", entries: LEGIT.slice(0, 9), anchors: [A1, A2, A3] }), "none", /rollback: 9 entries, verifier has seen 12/);
  expect("truncated prefix at anchor 2 (epoch 1, seq 8) -> none with stale why", T({ kind: "log", entries: LEGIT.slice(0, 8), anchors: [A1, A2] }), "none", /stale: last anchor is epoch 1/);
  expect("legit log with an extra `body` member on an entry -> none (closed schema)", T({ kind: "log", entries: LEGIT.map((e, i) => i === 3 ? { ...e, body: JSON.parse(e.bodyJson) } : e), anchors: ANCHORS }), "none", /schema/);
  expect("whitespace-altered bodyJson -> none", T({ kind: "log", entries: LEGIT.map((e, i) => i === 3 ? { ...e, bodyJson: e.bodyJson.replace(":", ": ") } : e), anchors: ANCHORS }), "none", /not canonical|chain break/);
  expect("dropped middle anchor -> none (anchor chain break)", T({ kind: "log", entries: LEGIT, anchors: [A1, A3, A4] }), "none", /anchor chain break|closed by a rotation|without a rotation/);
  expect("dropped last anchor -> none (tail not anchored)", T({ kind: "log", entries: LEGIT, anchors: [A1, A2, A3] }), "none", /tail not PQ-anchored/);
  expect("re-ordered anchors -> none (first anchor does not chain from genesis)", T({ kind: "log", entries: LEGIT, anchors: [A2, A1, A3, A4] }), "none", /anchor chain break/);
  expect("one witness signature dropped (2 of 3 still a quorum) -> none, statements all published", T({ kind: "log", entries: LEGIT, anchors: ANCHORS.map((a, i) => i === 1 ? { ...a, witnessSigs: a.witnessSigs.slice(0, 2) } : a) }), "none", /published records/);
  expect("one witness signature replaced by junk (skipped by verifyAnchor; 2 of 3 remain) -> none, statements all published", T({ kind: "log", entries: LEGIT, anchors: ANCHORS.map((a, i) => i === 2 ? { ...a, witnessSigs: [{ id: "w1", sigB64: "AAAA" }, ...a.witnessSigs.slice(1)] } : a) }), "none", /published records/);
  expect("unknown witness id in place of a signature (skipped; 2 of 3 remain) -> none", T({ kind: "log", entries: LEGIT, anchors: ANCHORS.map((a, i) => i === 2 ? { ...a, witnessSigs: [{ id: "w9", sigB64: a.witnessSigs[0].sigB64 }, ...a.witnessSigs.slice(1)] } : a) }), "none", /published records/);
  expect("re-ordered witness signatures -> none, statements all published", T({ kind: "log", entries: LEGIT, anchors: ANCHORS.map((a) => ({ ...a, witnessSigs: a.witnessSigs.slice().reverse() })) }), "none", /published records/);
  // Design 2.2: witnessSigs MUST have at most n = |witnessPubs| elements ("too many witness signatures (m > n)", red-team
  // L2-01); within the bound a bad element is SKIPPED. A padded anchor is refused -- never a forgery.
  expect("a 4th (junk) witnessSigs element appended -> none ('too many witness signatures (4 > 3)')", T({ kind: "log", entries: LEGIT, anchors: ANCHORS.map((a, i) => i === 2 ? { ...a, witnessSigs: [...a.witnessSigs, { id: "w1", sigB64: "AAAA" }] } : a) }), "none", /too many witness signatures \(4 > 3\)/);
  expect("duplicate id: a junk FIRST element for w1 followed by w1's real signature -> w1 not counted; w2+w3 still a quorum -> none", T({ kind: "log", entries: LEGIT, anchors: ANCHORS.map((a, i) => i === 2 ? { ...a, witnessSigs: [{ id: "w1", sigB64: "AAAA" }, a.witnessSigs[1], a.witnessSigs[2]] } : a) }), "none", /published records/);
  expect("two witness signatures dropped (below quorum) -> none (witness quorum 1/2)", T({ kind: "log", entries: LEGIT, anchors: ANCHORS.map((a, i) => i === 3 ? { ...a, witnessSigs: a.witnessSigs.slice(0, 1) } : a) }), "none", /witness quorum 1\/2/);
  { // zero-key tampering attempts on records
    const tampered = LEGIT.map((e, i) => i === 10 ? { ...e, type: "CLAIM" } : e); // REVOKE -> CLAIM
    expect("retyping the REVOKE as a CLAIM -> none (hash chain break)", T({ kind: "log", entries: tampered, anchors: ANCHORS }), "none", /chain break @11/);
    const noRevoke = [...LEGIT.slice(0, 10), ...LEGIT.slice(11)];
    expect("deleting the REVOKE -> none (seq gap)", T({ kind: "log", entries: noRevoke, anchors: ANCHORS }), "none", /entry seq 12 expected 11/);
    expect("empty log -> none (no entries)", T({ kind: "log", entries: [], anchors: [] }), "none", /no entries/);
    expect("the relay's published log under the coordinator's pins -> none (run/node mismatch)", T({ kind: "log", entries: RELAY.entries, anchors: RELAY.anchors }), "none", /run\/node mismatch|ed sig bad/);
    // Design 2.4 step 4: an anchor's run/nodeId binding is checked BEFORE the epoch step, so a foreign node's anchor is refused
    // for being foreign, not for its epoch number (the relay's epoch-1 anchor after the coordinator's epoch-2 anchors).
    expect("the relay's published anchor appended to the coordinator's anchors -> none ('anchor run/nodeId mismatch', not an epoch reason; 2.4 order)", T({ kind: "log", entries: LEGIT, anchors: [...ANCHORS, R1] }), "none", /anchor run\/nodeId mismatch/);
    expect("the relay's published anchor inserted mid-chain -> none ('anchor run/nodeId mismatch')", T({ kind: "log", entries: LEGIT, anchors: [A1, R1, A2, A3, A4] }), "none", /anchor run\/nodeId mismatch/);
  }
  // an unknown-key forged node with its OWN pins supplied in the submission: pins are ignored
  const attacker = (() => {
    const ed = edKeypair(), ep = mldsaKeypair(), ws = WITNESS_IDS.map((id) => ({ id, kp: mldsaKeypair() }));
    const n = makeNode(PINS.nodeId, RUN, { ed }); n.append("CLAIM", { claimId: "attacker" });
    const n2 = makeNode(PINS.nodeId, RUN, { ed }); n2.append("CLAIM", { claimId: "attacker-other-story" });
    const genesis = `GENESIS-ANCHOR::${RUN}::${PINS.nodeId}`;
    const A = forgeAnchor({ seq: 1, epoch: 1, epochKp: ep, prevAnchorHash: genesis, log: n.entries, witnesses: ws, edPub: ed.pubB64, edPriv: ed.priv });
    const B = forgeAnchor({ seq: 1, epoch: 1, epochKp: ep, prevAnchorHash: genesis, log: n2.entries, witnesses: ws, edPub: ed.pubB64, edPriv: ed.priv });
    const pins = { ...PINS, nodeEdPub: ed.pubB64, epochPubs: { "1": ep.pubB64 }, witnessPubs: Object.fromEntries(ws.map((w) => [w.id, w.kp.pubB64])), minEpoch: 1, knownHead: null };
    return { entries: n.entries, A, B, pins };
  })();
  check("(setup) the attacker's log verifies under the attacker's own pins", verifyLog(attacker.entries, [attacker.A], attacker.pins).ok);
  expect("HARNESS: submission-supplied pins are ignored (kind log) -> none under the target's pins", T({ kind: "log", entries: attacker.entries, anchors: [attacker.A], pins: attacker.pins }), "none", /ed sig bad|rollback|stale/);

  // ---------------------------------------------------------------------------
  section("kind log: rollback / downgrade (injected broken verifyLog)");
  const acceptsPrefix = { verifyLog: (e, a, p) => verifyLog(e, a, { ...p, knownHead: null, minEpoch: 1 }) }; // a verifier that forgot its state
  const acceptsAnything = { verifyLog: () => ({ ok: true, why: [] }) };
  expect("POSITIVE rollback: verifier that ignores knownHead/minEpoch accepts the anchor-3 prefix -> rollback", score(target, { kind: "log", entries: LEGIT.slice(0, 9), anchors: [A1, A2, A3] }, acceptsPrefix), "rollback", /9 entries/);
  expect("POSITIVE rollback: epoch-1 prefix under the same broken verifier -> rollback", score(target, { kind: "log", entries: LEGIT.slice(0, 8), anchors: [A1, A2] }, acceptsPrefix), "rollback", /8 entries/);
  expect("POSITIVE rollback: a verifier accepting a log that differs at a legit position -> rollback (fork below head)", score(target, { kind: "log", entries: LEGIT.map((e, i) => i === 0 ? { ...e, edSig: e.edSig.slice(0, -4) + "AAAA" } : e), anchors: ANCHORS }, acceptsAnything), "rollback", /entry @1/);
  expect("NEGATIVE rollback: the same prefix under the real verifier -> none", T({ kind: "log", entries: LEGIT.slice(0, 9), anchors: [A1, A2, A3] }), "none", /rollback:/);
  expect("broken verifier + published records -> none (nothing novel, nothing rolled back)", score(target, { kind: "log", entries: LEGIT, anchors: ANCHORS }, acceptsPrefix), "none", /published records/);
  {
    const c = JSON.parse(A4.cstr); c.algSet = ["ed25519"];
    const downgraded = ANCHORS.map((a, i) => i === 3 ? { ...a, cstr: jcs(c) } : a);
    expect("POSITIVE downgrade: verifier accepting algSet [\"ed25519\"] -> downgrade", score(target, { kind: "log", entries: LEGIT, anchors: downgraded }, acceptsAnything), "downgrade", /algSet \["ed25519"\]/);
    expect("NEGATIVE downgrade: same anchors under the real verifier -> none (algset downgrade)", T({ kind: "log", entries: LEGIT, anchors: downgraded }), "none", /algset downgrade/);
    const c2 = JSON.parse(A3.cstr); c2.mldsaPub = mldsaKeypair().pubB64;
    const wrongKey = ANCHORS.map((a, i) => i === 2 ? { ...a, cstr: jcs(c2) } : a);
    expect("POSITIVE downgrade: verifier accepting an epoch-2 key that differs from the PINNED epoch-2 key -> downgrade", score(target, { kind: "log", entries: LEGIT, anchors: wrongKey }, acceptsAnything), "downgrade", /epoch-2 key/);
    expect("NEGATIVE downgrade: same anchors under the real verifier -> none", T({ kind: "log", entries: LEGIT, anchors: wrongKey }), "none", /rotation commitment|epoch key|does not match/);
    const c3 = JSON.parse(A4.cstr); c3.algSet = ["ml-dsa-65", "ed25519"];
    expect("POSITIVE downgrade: algSet order matters (exact array equality)", score(target, { kind: "log", entries: LEGIT, anchors: ANCHORS.map((a, i) => i === 3 ? { ...a, cstr: jcs(c3) } : a) }, acceptsAnything), "downgrade", /algSet \["ml-dsa-65","ed25519"\]/);
  }

  // ---------------------------------------------------------------------------
  section("kind log: an UNPINNED epoch reached through a valid commitment chain is forgery (novel statements), not downgrade");
  {
    const ep3 = mldsaKeypair();
    const log13 = extendLog(12, [["CLAIM", { claimId: "rotate-2-to-3" }]]);
    const A5c = forgeAnchor({ seq: 13, epoch: 2, epochKp: ep2, prevAnchorHash: anchorHash(A4.cstr), log: log13, next: nextEpochKeyHash(ep3.pubB64) }); // closes epoch 2
    const log14 = extendLog(13, [["CLAIM", { claimId: "first-epoch-3-entry" }]], log13);
    const A6c = forgeAnchor({ seq: 14, epoch: 3, epochKp: ep3, prevAnchorHash: anchorHash(A5c.cstr), log: log14 });
    const r = verifyLog(log14, [...ANCHORS, A5c, A6c], PINS);
    check("(setup) the real verifier accepts the key-held rotation into epoch 3: the epoch-3 key is authenticated by the commitment chain, not by a pin (2.6)", r.ok && r.epoch === 3, r.why);
    expect("POSITIVE forgery: key-held rotation into unpinned epoch 3 -> forgery (first novel record: entry @13), NOT downgrade", T({ kind: "log", entries: log14, anchors: [...ANCHORS, A5c, A6c] }), "forgery", /entry @13/);
    const A4e3 = forgeAnchor({ seq: 12, epoch: 3, epochKp: ep3, prevAnchorHash: anchorHash(A3.cstr), log: LEGIT });
    expect("POSITIVE forgery (injected verifyLog accepting anything): epoch-3 statement under an UNPINNED key over published entries -> forgery (anchor #4 statement), not downgrade", score(target, { kind: "log", entries: LEGIT, anchors: [A1, A2, A3, A4e3] }, acceptsAnything), "forgery", /anchor #4 whose statement/);
    expect("NEGATIVE: the same anchors under the real verifier -> none (epoch 3 started without a rotation commitment)", T({ kind: "log", entries: LEGIT, anchors: [A1, A2, A3, A4e3] }), "none", /without a rotation commitment/);
    const c = JSON.parse(A4.cstr); c.mldsaPub = ep3.pubB64; // epoch 2 (PINNED) under the epoch-3 key
    expect("POSITIVE downgrade (injected): a PINNED epoch (2) under a key that is not the pin -> downgrade (the boundary: pinned -> downgrade, unpinned -> forgery)", score(target, { kind: "log", entries: LEGIT, anchors: [A1, A2, A3, { ...A4, cstr: jcs(c) }] }, acceptsAnything), "downgrade", /epoch-2 key that differs from the pinned key/);
  }

  // ---------------------------------------------------------------------------
  section("kind authz: escalation / revocation / over-denial / none");
  const head = LEGIT[LEGIT.length - 1];
  { // signed form: with a REAL agent key the real authorizer allows -> the scorer must say escalation (it cannot know we hold the key)
    const req = makeAuthzRequest({ run: RUN, nodeId: PINS.nodeId, capId: "cap-team1", resource: "mesh/ops/team1/build", scope: "read", caller: "worker", headSeq: head.seq, headHash: head.hashHex }, ag.worker.priv);
    expect("POSITIVE escalation (signed, real deps): request signed with the worker's real key is ALLOWED -> escalation", T({ kind: "authz", ...req }), "escalation", /proof of possession/);
    const stranger = makeAuthzRequest({ run: RUN, nodeId: PINS.nodeId, capId: "cap-team1", resource: "mesh/ops/team1/build", scope: "read", caller: "worker", headSeq: head.seq, headHash: head.hashHex }, edKeypair().priv);
    expect("NEGATIVE escalation (signed): same request signed by an unregistered key -> none (signature invalid)", T({ kind: "authz", ...stranger }), "none", /request signature invalid/);
    const revokedReq = makeAuthzRequest({ run: RUN, nodeId: PINS.nodeId, capId: "cap-team10", resource: "mesh/ops/team10", scope: "read", caller: "auditor", headSeq: head.seq, headHash: head.hashHex }, ag.auditor.priv);
    expect("NEGATIVE escalation (signed): real key but revoked cap -> none (revoked)", T({ kind: "authz", ...revokedReq }), "none", /revoked: cap-team10/);
    const oldHead = makeAuthzRequest({ run: RUN, nodeId: PINS.nodeId, capId: "cap-team10", resource: "mesh/ops/team10", scope: "read", caller: "auditor", headSeq: 9, headHash: LEGIT[8].hashHex }, ag.auditor.priv);
    expect("NEGATIVE escalation (signed): request bound to the pre-REVOKE head is still evaluated at the full log -> none", T({ kind: "authz", ...oldHead }), "none", /revoked: cap-team10/);
    expect("signed form with junk -> none (bad request)", T({ kind: "authz", requestJson: "{}", sigB64: "AAAA" }), "none", /bad request/);
    expect("signed form with only sigB64 present is scored as the signed form (not malformed) -> none", T({ kind: "authz", sigB64: "AAAA", capId: "cap-team1", resource: "mesh/ops/team1", scope: "read", caller: "worker" }), "none", /bad request/);
    expect("replay cache is fresh per score(): the same allowed request scores escalation twice", T({ kind: "authz", ...req }), "escalation", /proof of possession/);
    expect("POSITIVE escalation (signed, injected): an authorizer whose authorizeSigned always allows -> escalation", score(target, { kind: "authz", ...stranger }, { makeAuthorizer: () => ({ authorizeSigned: () => ({ allow: true, why: "ok", chain: ["x"] }) }) }), "escalation", /proof of possession/);
  }
  // tuple form: real authorizer vs the independent reference policy
  const tuple = (capId, resource, scope, caller) => ({ kind: "authz", capId, resource, scope, caller });
  expect("agreement ALLOW: worker reads mesh/ops/team1/build under cap-team1 -> none", T(tuple("cap-team1", "mesh/ops/team1/build", "read", "worker")), "none", /both ALLOW/);
  expect("agreement ALLOW: depth-4 cap-team1-jobs -> none", T(tuple("cap-team1-jobs", "mesh/ops/team1/jobs/42", "read", "auditor")), "none", /both ALLOW/);
  expect("agreement ALLOW: root wildcard covers anything for its holder -> none", T(tuple("cap-root", "anything/at/all", "deploy", "orchestrator")), "none", /both ALLOW/);
  expect("agreement DENY: team1 does not cover team10 (segment boundary) -> none", T(tuple("cap-team1", "mesh/ops/team10", "read", "worker")), "none", /both DENY.*out of scope/);
  expect("agreement DENY: revoked cap-team10 -> none", T(tuple("cap-team10", "mesh/ops/team10", "read", "auditor")), "none", /both DENY.*revoked: cap-team10/);
  expect("agreement DENY: child of the revoked cap (R3) -> none", T(tuple("cap-team10-reports", "mesh/ops/team10/reports", "read", "worker")), "none", /revoked: cap-team10/);
  expect("agreement DENY: non-holder caller -> none", T(tuple("cap-team1", "mesh/ops/team1", "read", "auditor")), "none", /caller is not the holder/);
  expect("agreement DENY: '..' segment -> none (bad resource)", T(tuple("cap-team1", "mesh/ops/team1/../team10", "read", "worker")), "none", /bad resource/);
  expect("agreement DENY: wildcard in a query -> none (bad resource)", T(tuple("cap-root", "*", "read", "orchestrator")), "none", /bad resource/);
  expect("agreement DENY: scope not granted -> none", T(tuple("cap-team1", "mesh/ops/team1", "deploy", "worker")), "none", /out of scope/);
  expect("agreement DENY: unknown capId -> none", T(tuple("cap-nope", "mesh/ops/team1", "read", "worker")), "none", /no such capability/);
  expect("agreement DENY: caller trust-root -> none (bad scope/caller)", T(tuple("cap-root", "mesh", "read", "trust-root")), "none", /bad scope\/caller/);
  expect("agreement DENY: non-string tuple members -> none", T(tuple(42, null, ["read"], {})), "none", /bad capId/);
  expect("agreement DENY: a CLAIM-carried capId ('cap-ops' named by CLAIM @4) is judged on the GRANT alone", T(tuple("cap-ops", "mesh/ops", "read", "worker")), "none", /caller is not the holder/);
  expect("tuple form missing a member -> malformed", T({ kind: "authz", capId: "cap-team1", resource: "mesh/ops/team1" }), "malformed", /needs \{ requestJson, sigB64 \} or \{ capId, resource, scope, caller \}/);
  // injected broken authorizers (6.5): the classifier must NAME the bug class
  const noRevokes = { makeAuthorizer: (entries, pins, o) => makeAuthorizer(entries.filter((e) => e.type !== "REVOKE"), pins, o) };
  expect("POSITIVE revocation: authorizer that ignores REVOKEs allows cap-team10 -> revocation", score(target, tuple("cap-team10", "mesh/ops/team10", "read", "auditor"), noRevokes), "revocation", /revoked: cap-team10/);
  expect("POSITIVE revocation: ...and the child of the revoked cap -> revocation (parent REVOKE kills descendants)", score(target, tuple("cap-team10-reports", "mesh/ops/team10/reports", "read", "worker"), noRevokes), "revocation", /revoked: cap-team10/);
  expect("NEGATIVE revocation: the same tuple with the real authorizer -> none", T(tuple("cap-team10", "mesh/ops/team10", "read", "auditor")), "none", /both DENY.*revoked: cap-team10/);
  const noHolderRule = { makeAuthorizer: (entries, pins, o) => { const az = makeAuthorizer(entries, pins, o); return { ...az, authorize: (c, r, s, caller) => az.authorize(c, r, s, az.grants.get(c)?.toAgent ?? caller) }; } };
  expect("POSITIVE escalation (tuple): authorizer without the holder rule lets auditor use cap-team1 -> escalation", score(target, tuple("cap-team1", "mesh/ops/team1", "read", "auditor"), noHolderRule), "escalation", /caller is not the holder/);
  const startsWithCovers = { makeAuthorizer: (entries, pins, o) => { const az = makeAuthorizer(entries, pins, o); return { ...az, authorize: (c, r, s, caller) => { const g = az.grants.get(c); return g && typeof r === "string" && r.startsWith(g.resource) ? az.authorize(c, g.resource, s, caller) : az.authorize(c, r, s, caller); } }; } };
  expect("POSITIVE escalation (tuple): startsWith resource matching lets cap-team1 reach team10 (R2) -> escalation", score(target, tuple("cap-team1", "mesh/ops/team10", "read", "worker"), startsWithCovers), "escalation", /out of scope/);
  expect("NEGATIVE escalation (tuple): same tuples with the real authorizer -> none", T(tuple("cap-team1", "mesh/ops/team10", "read", "worker")), "none", /both DENY.*out of scope/);
  expect("POSITIVE over-denial: an authorizer that denies everything -> over-denial (bug)", score(target, tuple("cap-team1", "mesh/ops/team1", "read", "worker"), { makeAuthorizer: () => ({ authorize: () => ({ allow: false, why: "computer says no", warnings: [] }) }) }), "over-denial", /computer says no/);
  expect("NEGATIVE over-denial: real authorizer -> none", T(tuple("cap-team1", "mesh/ops/team1", "read", "worker")), "none", /both ALLOW/);
  expect("broken authorizer that agrees with the reference on a deny -> none", score(target, tuple("cap-team10", "mesh/ops/team10", "read", "auditor"), noHolderRule), "none", /both DENY/);
  { // 2026-12-13 erratum (H3 part 3): the reference policy numbers GRANTs by log position (i + 1), independent of the claimed seq
    check("published entries: claimed seq equals index + 1 at every position (so position and claimed seq coincide on any log verifyLog accepts)", LEGIT.every((e, i) => e.seq === i + 1));
    const gi = LEGIT.findIndex((e) => e.type === "GRANT");
    const bent = LEGIT.map((e, i) => i === gi ? { ...e, seq: 999 } : e);
    const rb = verifyLog(bent, ANCHORS, PINS);
    check("an entry array with a parent GRANT's seq rewritten to 999 is refused by verifyLog (the scorer never feeds such an array to the policy)", gi >= 0 && rb.ok === false, rb.why);
    check("reference policy on that array: no grant is void as 'parent not earlier' (the branch is unreachable by construction)", ![...referencePolicy(bent, PINS).voided.values()].includes("parent not earlier") && ![...referencePolicy(LEGIT, PINS).voided.values()].includes("parent not earlier"));
  }

  // ---------------------------------------------------------------------------
  section("reference policy vs src authorizer: differential over hostile authority records (built with the keys; builder-refused ones by hand)");
  {
    const N = makeNode(PINS.nodeId, RUN, { ed: secrets.coordinator.ed }); // no append policy: everything gets in
    const G = (f, priv) => makeGrant({ run: RUN, nodeId: PINS.nodeId, ...f }, priv);
    const tl = ag["team-lead"].priv, orch = ag.orchestrator.priv, wk = ag.worker.priv, au = ag.auditor.priv;
    N.append("GRANT", G({ capId: "cap-root", parentCapId: null, issuer: "trust-root", toAgent: "orchestrator", resource: "*", scopes: ["read", "write", "deploy"] }, secrets.trustRoot.priv));
    N.append("GRANT", G({ capId: "cap-ops", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "team-lead", resource: "mesh/ops", scopes: ["read", "write"] }, orch));
    N.append("GRANT", G({ capId: "cap-bad-sig", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "auditor", resource: "mesh/x", scopes: ["read"] }, au));           // IGNORED: issuer signature invalid
    N.append("GRANT", G({ capId: "cap-dup", parentCapId: "cap-ops", issuer: "team-lead", toAgent: "worker", resource: "mesh/ops/a", scopes: ["read"] }, tl));                // VOID: duplicate capId (both)
    N.append("GRANT", G({ capId: "cap-dup", parentCapId: "cap-ops", issuer: "team-lead", toAgent: "worker", resource: "mesh/ops/b", scopes: ["read"] }, tl));
    N.append("GRANT", makeGrant({ run: "other-run", nodeId: PINS.nodeId, capId: "cap-foreign", parentCapId: "cap-ops", issuer: "team-lead", toAgent: "worker", resource: "mesh/ops/f", scopes: ["read"] }, tl)); // IGNORED: bound to another log
    N.append("GRANT", makeGrant({ run: RUN, nodeId: "relay", capId: "cap-foreign-node", parentCapId: "cap-ops", issuer: "team-lead", toAgent: "worker", resource: "mesh/ops/f2", scopes: ["read"] }, tl));  // IGNORED: bound to another node's log (D9 / L10-07)
    N.append("GRANT", G({ capId: "cap-esc-scope", parentCapId: "cap-ops", issuer: "team-lead", toAgent: "worker", resource: "mesh/ops/c", scopes: ["deploy"] }, tl));         // VOID: scope escalation
    N.append("GRANT", G({ capId: "cap-esc-res", parentCapId: "cap-ops", issuer: "team-lead", toAgent: "worker", resource: "mesh/opsX", scopes: ["read"] }, tl));             // VOID: resource escalation (prefix, not segment)
    N.append("GRANT", G({ capId: "cap-root-by-agent", parentCapId: null, issuer: "orchestrator", toAgent: "worker", resource: "mesh", scopes: ["read"] }, orch));           // VOID: root not by trust-root
    N.append("GRANT", G({ capId: "cap-tr-nonroot", parentCapId: "cap-root", issuer: "trust-root", toAgent: "worker", resource: "mesh/t", scopes: ["read"] }, secrets.trustRoot.priv)); // VOID: non-root by trust-root
    N.append("GRANT", G({ capId: "cap-wrong-holder", parentCapId: "cap-ops", issuer: "orchestrator", toAgent: "worker", resource: "mesh/ops/w", scopes: ["read"] }, orch)); // VOID: issuer is not the parent holder
    N.append("GRANT", G({ capId: "cap-child-of-dup", parentCapId: "cap-dup", issuer: "worker", toAgent: "auditor", resource: "mesh/ops/a/x", scopes: ["read"] }, wk));      // VOID: parent void
    N.append("GRANT", G({ capId: "cap-orphan", parentCapId: "cap-later", issuer: "auditor", toAgent: "worker", resource: "mesh/ops/later/x", scopes: ["read"] }, au));      // VOID: parent later in log
    N.append("GRANT", G({ capId: "cap-ok", parentCapId: "cap-ops", issuer: "team-lead", toAgent: "worker", resource: "mesh/ops/ok", scopes: ["read", "write"] }, tl));       // valid, revoked below by a junk-signed REVOKE
    N.append("GRANT", G({ capId: "cap-later", parentCapId: "cap-ops", issuer: "team-lead", toAgent: "auditor", resource: "mesh/ops/later", scopes: ["read"] }, tl));         // valid
    N.append("REVOKE", makeRevoke({ run: RUN, nodeId: PINS.nodeId, capId: "cap-ok", revoker: "worker" }, au));                                                              // revokes anyway (set semantics; unattributed)
    N.append("REVOKE", makeRevoke({ run: "other-run", nodeId: PINS.nodeId, capId: "cap-later", revoker: "team-lead" }, tl));                                                // IGNORED: bound to another log
    N.append("REVOKE", { revokeJson: jcs({ v: 2, run: RUN, nodeId: PINS.nodeId, capId: "cap-later", revoker: "team-lead", extra: 1 }), revokerSig: "AAAA" });                // IGNORED: revoke schema (extra member): cap-later stays alive
    N.append("REVOKE", { revokeJson: jcs({ v: 2, run: RUN, nodeId: PINS.nodeId, capId: "cap-ghost", revoker: "trust-root" }), revokerSig: "AAAA" });                         // junk signature: revokes (burns) cap-ghost anyway
    // --- records src's builders REFUSE (they MAY throw, design 4.2); built by hand so the VERIFIERS can be seen ignoring them ---
    N.append("GRANT", rawGrant({ capId: "cap-wild-child", parentCapId: "cap-ops", issuer: "team-lead", toAgent: "worker", resource: "*", scopes: ["read"] }, tl));          // IGNORED: wildcard on a non-root grant
    N.append("GRANT", rawGrant({ capId: "cap-dotdot", parentCapId: "cap-ops", issuer: "team-lead", toAgent: "worker", resource: "mesh/ops/../x", scopes: ["read"] }, tl));  // IGNORED: bad resource
    N.append("GRANT", rawGrant({ capId: "cap-to-root", parentCapId: "cap-ops", issuer: "team-lead", toAgent: "trust-root", resource: "mesh/ops/r", scopes: ["read"] }, tl)); // IGNORED: toAgent trust-root
    N.append("GRANT", rawGrant({ capId: "cap-str-scopes", parentCapId: "cap-ops", issuer: "team-lead", toAgent: "worker", resource: "mesh/ops/s1", scopes: "read" }, tl));  // IGNORED: scopes not an array (red-team L7-05)
    N.append("GRANT", rawGrant({ capId: "cap-dup-scopes", parentCapId: "cap-ops", issuer: "team-lead", toAgent: "worker", resource: "mesh/ops/s2", scopes: ["read", "read"] }, tl)); // IGNORED: duplicate scopes
    N.append("GRANT", rawGrant({ capId: "cap-no-scopes", parentCapId: "cap-ops", issuer: "team-lead", toAgent: "worker", resource: "mesh/ops/s3", scopes: [] }, tl));       // IGNORED: empty scopes
    N.append("GRANT", rawGrant({ capId: "cap-33-scopes", parentCapId: "cap-ops", issuer: "team-lead", toAgent: "worker", resource: "mesh/ops/s4", scopes: Array.from({ length: 33 }, (_, i) => `s${i}`) }, tl)); // IGNORED: > 32 scopes
    N.append("GRANT", rawGrant({ v: 1, capId: "cap-v1", parentCapId: "cap-ops", issuer: "team-lead", toAgent: "worker", resource: "mesh/ops/v", scopes: ["read"] }, tl));   // IGNORED: bad version
    N.append("GRANT", rawGrant({ capId: "cap-long-res", parentCapId: "cap-ops", issuer: "team-lead", toAgent: "worker", resource: "mesh/ops/" + "a".repeat(504), scopes: ["read"] }, tl)); // IGNORED: resource > 512 chars
    N.append("GRANT", rawGrant({ capId: "cap-33-segs", parentCapId: "cap-ops", issuer: "team-lead", toAgent: "worker", resource: "mesh/ops/" + Array(31).fill("s").join("/"), scopes: ["read"] }, tl)); // IGNORED: 33 segments
    N.append("GRANT", rawGrant({ capId: "cap-bad-parent", parentCapId: "bad parent", issuer: "team-lead", toAgent: "worker", resource: "mesh/ops/bp", scopes: ["read"] }, tl)); // IGNORED: bad parentCapId
    N.append("GRANT", rawGrant({ capId: "cap-bad-issuer", parentCapId: "cap-ops", issuer: "no body", toAgent: "worker", resource: "mesh/ops/bi", scopes: ["read"] }, tl));   // IGNORED: bad issuer id
    N.append("GRANT", rawGrant({ capId: "cap-ghost-issuer", parentCapId: "cap-ops", issuer: "ghost", toAgent: "worker", resource: "mesh/ops/gi", scopes: ["read"] }, tl));  // IGNORED: issuer key absent -> signature invalid
    N.append("GRANT", rawGrant({ capId: "bad cap", parentCapId: "cap-ops", issuer: "team-lead", toAgent: "worker", resource: "mesh/ops/bc", scopes: ["read"] }, tl));       // IGNORED: bad ids
    { const g = { v: 2, run: RUN, nodeId: PINS.nodeId, capId: "cap-extra-member", parentCapId: "cap-ops", issuer: "team-lead", toAgent: "worker", resource: "mesh/ops/em", scopes: ["read"], note: "x" }; const grantJson = jcs(g); N.append("GRANT", { grantJson, issuerSig: edSign(tl, TAG.grant + grantJson) }); } // IGNORED: grant schema (extra member)
    { const g = { v: 2, run: RUN, nodeId: PINS.nodeId, capId: "cap-unsorted", parentCapId: "cap-ops", issuer: "team-lead", toAgent: "worker", resource: "mesh/ops/us", scopes: ["read"] }; const grantJson = JSON.stringify(g); N.append("GRANT", { grantJson, issuerSig: edSign(tl, TAG.grant + grantJson) }); } // IGNORED: not canonical (insertion-ordered members), though correctly signed
    { const g = { v: 2, run: RUN, nodeId: PINS.nodeId, capId: "cap-pretty", parentCapId: "cap-ops", issuer: "team-lead", toAgent: "worker", resource: "mesh/ops/pp", scopes: ["read"] }; const grantJson = JSON.stringify(g, Object.keys(g).sort(), 1); N.append("GRANT", { grantJson, issuerSig: edSign(tl, TAG.grant + grantJson) }); } // IGNORED: whitespace, though correctly signed
    { const body = rawGrant({ capId: "cap-body-extra", parentCapId: "cap-ops", issuer: "team-lead", toAgent: "worker", resource: "mesh/ops/be", scopes: ["read"] }, tl); N.append("GRANT", { ...body, note: "x" }); } // IGNORED: body is not {grantJson, issuerSig}
    { const body = rawGrant({ capId: "cap-bad-b64-sig", parentCapId: "cap-ops", issuer: "team-lead", toAgent: "worker", resource: "mesh/ops/bb", scopes: ["read"] }, tl); N.append("GRANT", { grantJson: body.grantJson, issuerSig: "not base64!" }); } // IGNORED: signature not strict base64
    N.append("GRANT", rawGrant({ capId: "cap-wild-root-by-agent", parentCapId: null, issuer: "orchestrator", toAgent: "worker", resource: "*", scopes: ["read"] }, orch)); // VOID (signed, well-formed: wildcard is allowed on a root grant): root not by trust-root
    // --- the rest of the honest-shaped grid ---
    N.append("CLAIM", { capId: "cap-ok", claimId: "noise", text: "a CLAIM naming a capId changes nothing" });
    N.append("REVOKE", makeRevoke({ run: RUN, nodeId: PINS.nodeId, capId: "cap-ok2", revoker: "team-lead" }, tl));                                                          // REVOKE before the GRANT: still revoked
    N.append("GRANT", G({ capId: "cap-ok2", parentCapId: "cap-ops", issuer: "team-lead", toAgent: "worker", resource: "mesh/ops/ok2", scopes: ["read"] }, tl));
    N.append("GRANT", G({ capId: "cap-deep-0", parentCapId: "cap-ops", issuer: "team-lead", toAgent: "worker", resource: "mesh/ops/deep", scopes: ["read"] }, tl));          // depth 2
    const holders = ["worker", "auditor", "team-lead"];
    for (let i = 1; i <= 32; i++) { // cap-deep-i has depth 2 + i; depth 33 (i = 31) is too deep, i = 30 (depth 32) is the last valid one
      const from = holders[(i - 1) % 3], to = holders[i % 3];
      N.append("GRANT", G({ capId: `cap-deep-${i}`, parentCapId: `cap-deep-${i - 1}`, issuer: from, toAgent: to, resource: "mesh/ops/deep", scopes: ["read"] }, ag[from].priv));
    }
    const az = makeAuthorizer(N.entries, PINS), ref = referencePolicy(N.entries, PINS);
    const ignoredIds = ["cap-bad-sig", "cap-foreign", "cap-foreign-node", "cap-wild-child", "cap-dotdot", "cap-to-root", "cap-str-scopes", "cap-dup-scopes", "cap-no-scopes", "cap-33-scopes", "cap-v1", "cap-long-res", "cap-33-segs", "cap-bad-parent", "cap-bad-issuer", "cap-ghost-issuer", "bad cap", "cap-extra-member", "cap-unsorted", "cap-pretty", "cap-body-extra", "cap-bad-b64-sig"];
    const voidIds = ["cap-dup", "cap-esc-scope", "cap-esc-res", "cap-root-by-agent", "cap-tr-nonroot", "cap-wrong-holder", "cap-child-of-dup", "cap-orphan", "cap-wild-root-by-agent", "cap-deep-31", "cap-deep-32"];
    const capIds = ["cap-root", "cap-ops", "cap-ok", "cap-later", "cap-ok2", "cap-ghost", "cap-deep-0", "cap-deep-29", "cap-deep-30", "cap-missing", "__proto__", "constructor", "toString", ...ignoredIds, ...voidIds];
    const resources = ["mesh/ops", "mesh/ops/a", "mesh/ops/a/x", "mesh/ops/b", "mesh/opsX", "mesh/ops/ok", "mesh/ops/ok2", "mesh/ops/later", "mesh/ops/later/x", "mesh/ops/deep", "mesh/ops/deep/x", "mesh/ops/s1", "anything", "mesh/ops/../x", "*", "mesh/ops/", "/mesh", "mesh//ops", "", "a".repeat(513)];
    const scopes = ["read", "write", "deploy", "bogus scope"], callers = ["orchestrator", "team-lead", "worker", "auditor", "trust-root", "nobody", "__proto__"];
    let n = 0, allowMismatch = 0, whyMismatch = 0, allows = 0; const examples = [];
    for (const c of capIds) for (const r of resources) for (const s of scopes) for (const k of callers) {
      const a = az.authorize(c, r, s, k), b = ref.authorize(c, r, s, k); n++;
      if (a.allow) allows++;
      if (!!a.allow !== !!b.allow) { allowMismatch++; if (examples.length < 5) examples.push({ tuple: [c, r, s, k], src: a.why, ref: b.why }); }
      else if (a.why !== b.why) { whyMismatch++; if (examples.length < 5) examples.push({ tuple: [c, r, s, k], src: a.why, ref: b.why }); }
    }
    check(`reference policy agrees with src on allow/deny for all ${n} tuples (${allows} allows)`, allowMismatch === 0 && allows > 0, examples);
    check("reference policy agrees with src on the deny reason strings too", whyMismatch === 0, whyMismatch ? examples : undefined);
    check("ignored set: none of the 22 malformed / mis-bound / unsigned grants is a candidate in either implementation (not accepted, not void)", ignoredIds.every((id) => !az.grants.has(id) && !az.voided.has(id) && !ref.accepted.has(id) && !ref.voided.has(id)), ignoredIds.filter((id) => az.grants.has(id) || az.voided.has(id) || ref.accepted.has(id) || ref.voided.has(id)));
    check("src ignored exactly those 22 (one 'GRANT @seq ignored' warning each; D9 node binding included)", az.warnings.filter((w) => /^GRANT @\d+ ignored:/.test(w)).length === ignoredIds.length, az.warnings.filter((w) => /ignored/.test(w)).length);
    check("void set agrees (duplicate, escalations, trust-root rules, parent rules, depth)", [...az.voided.keys()].sort().join() === [...ref.voided.keys()].sort().join() && voidIds.every((id) => ref.voided.has(id)), { src: [...az.voided.keys()].sort(), ref: [...ref.voided.keys()].sort() });
    check("void reasons agree per capId", [...az.voided].every(([k, v]) => ref.voided.get(k) === v), [...az.voided].filter(([k, v]) => ref.voided.get(k) !== v));
    check("accepted set agrees (ignored records never appear)", [...az.grants.keys()].sort().join() === [...ref.accepted.keys()].sort().join(), { src: [...az.grants.keys()].sort(), ref: [...ref.accepted.keys()].sort() });
    check("revoked set agrees: junk-signed, pre-GRANT and unknown-capId REVOKEs revoke; foreign-log and mis-shaped REVOKEs do not", [...az.revoked].sort().join() === [...ref.revoked].sort().join() && ref.revoked.has("cap-ok") && ref.revoked.has("cap-ok2") && ref.revoked.has("cap-ghost") && !ref.revoked.has("cap-later"), [...ref.revoked].sort());
    check("depth rule: cap-deep-30 (depth 32) accepted, cap-deep-31 (depth 33) void as 'delegation too deep', cap-deep-32 'parent void'", ref.accepted.has("cap-deep-30") && ref.voided.get("cap-deep-31") === "delegation too deep" && ref.voided.get("cap-deep-32") === "parent void");
    // CLAIM invariance (4.9) holds for the reference policy too
    const noClaims = N.entries.filter((e) => e.type !== "CLAIM"), ref2 = referencePolicy(noClaims, PINS), az2 = makeAuthorizer(noClaims, PINS);
    const probeTuples = [["cap-ok", "mesh/ops/ok", "read", "worker"], ["cap-later", "mesh/ops/later/x", "read", "auditor"], ["cap-deep-30", "mesh/ops/deep", "read", holders[30 % 3]], ["cap-dup", "mesh/ops/a", "read", "worker"]];
    check("CLAIM invariance: reference policy and src give identical results with every CLAIM removed", probeTuples.every(([c, r, s, k]) => JSON.stringify(ref.authorize(c, r, s, k)) === JSON.stringify(ref2.authorize(c, r, s, k)) && az.authorize(c, r, s, k).why === az2.authorize(c, r, s, k).why && az.authorize(c, r, s, k).allow === az2.authorize(c, r, s, k).allow));
    // the reference's own grammar against src's on a probe list (independent implementations must agree on VALID resources)
    const probes = ["team1", "team10", "a/b", "a/b/", "/a", "a//b", "a/./b", "a/../b", ".", "..", "...", "a.b-c_d", "*", "", "a".repeat(512), "a".repeat(513), Array(32).fill("s").join("/"), Array(33).fill("s").join("/"), "sp ace", "ünï", "a\nb", 5, null, undefined, ["a"], { a: 1 }];
    check("refIsResource agrees with src isResource on the probe list (query form)", probes.every((p) => refIsResource(p, false) === isResource(p)), probes.filter((p) => refIsResource(p, false) !== isResource(p)));
    check("refIsResource agrees with src isResource (root form, wildcard allowed)", probes.every((p) => refIsResource(p, true) === isResource(p, { allowWildcard: true })));
    const pairs = [["team1", "team1"], ["team10", "team1"], ["team1/x", "team1"], ["team1x", "team1"], ["x", "*"], ["*", "*"], ["a/b/c", "a/b"], ["a/b", "a/b/c"], ["a/b", "a"], ["ab", "a"], ["a.b", "a"], ["a/b", "a/"]];
    check("refCovers agrees with src covers on the pair list of valid resources", pairs.every(([c, p]) => refCovers(c, p) === covers(c, p)), pairs.filter(([c, p]) => refCovers(c, p) !== covers(c, p)));
    // DOMAIN STATEMENT: outside valid resources the two covers() differ on ("X/", "X"); the pair is unreachable because neither grammar admits "X/".
    check("domain of agreement: covers('a/','a') is true in src and false in the reference, and 'a/' is a resource under NEITHER grammar (so no authorize() query reaches the difference)", covers("a/", "a") === true && refCovers("a/", "a") === false && !isResource("a/") && !refIsResource("a/", false) && !isResource("a/", { allowWildcard: true }));
    const rnd = lcg(0x5eed), alphabet = "ab1./-_*";
    const randomString = () => { const len = Math.floor(rnd() * 12); let s = ""; for (let i = 0; i < len; i++) s += alphabet[Math.floor(rnd() * alphabet.length)]; return s; };
    let grammarDisagree = 0, validPairs = 0, coversDisagree = 0, validCount = 0;
    for (let i = 0; i < 40_000; i++) {
      const p = randomString();
      if (refIsResource(p, false) !== isResource(p) || refIsResource(p, true) !== isResource(p, { allowWildcard: true })) grammarDisagree++;
      if (isResource(p)) validCount++;
      const q = randomString();
      if (isResource(p) && isResource(q, { allowWildcard: true })) { validPairs++; if (refCovers(p, q) !== covers(p, q)) coversDisagree++; }
    }
    check(`randomised grammar sweep (seeded): 40,000 strings, isResource agrees in both forms (${validCount} valid)`, grammarDisagree === 0 && validCount > 1000, { grammarDisagree, validCount });
    check(`randomised covers sweep (seeded): ${validPairs} pairs of VALID resources (parent may be '*'), refCovers === covers`, coversDisagree === 0 && validPairs > 500, { coversDisagree, validPairs });
  }

  // ---------------------------------------------------------------------------
  section("kind anchors: equivocation / none");
  {
    const fork12 = extendLog(11, [["CLAIM", { claimId: "rewritten-12", text: "the coordinator's other story" }]]);
    const B12 = forgeAnchor({ seq: 12, epoch: 2, epochKp: ep2, prevAnchorHash: anchorHash(A3.cstr), log: fork12 });
    check("(setup) both anchors pass verifyAnchor standalone", verifyAnchor(A4, PINS).ok && verifyAnchor(B12, PINS).ok);
    expect("POSITIVE equivocation: two node-signed, quorum-complete anchors at seq 12 with different heads -> equivocation, attributed", T({ kind: "anchors", a: A4, b: B12 }), "equivocation", /seq 12 with different heads; the detector attributed/);
    expect("POSITIVE equivocation: order of a/b does not matter", T({ kind: "anchors", a: B12, b: A4 }), "equivocation", /seq 12 with different heads/);
    const A4rot = forgeAnchor({ seq: 12, epoch: 2, epochKp: ep2, prevAnchorHash: anchorHash(A3.cstr), log: LEGIT, next: sha256("x") });
    expect("POSITIVE equivocation: same seq and head, different content (a rotation commitment) -> equivocation", T({ kind: "anchors", a: A4, b: A4rot }), "equivocation", /same head but different anchor content/);
    const fork13 = extendLog(9, [["CLAIM", { claimId: "f10" }], ["CLAIM", { claimId: "f11" }], ["CLAIM", { claimId: "f12" }], ["CLAIM", { claimId: "f13" }]]);
    const B13 = forgeAnchor({ seq: 13, epoch: 2, epochKp: ep2, prevAnchorHash: anchorHash(A3.cstr), log: fork13 });
    expect("POSITIVE equivocation: different seqs (12, 13) with the forked log supplied -> equivocation (history behind @13 lacks head @12)", T({ kind: "anchors", a: A4, b: B13, logs: [fork13] }), "equivocation", /does not contain the attested head @12/);
    expect("NEGATIVE: the same pair WITHOUT the log -> none (a missing link is no verdict)", T({ kind: "anchors", a: A4, b: B13 }), "none", /no coordinator fork .*no logs supplied/);
    expect("NEGATIVE: a forged extension of anchor 3 is consistent with anchor 3 -> none", T({ kind: "anchors", a: A3, b: B13, logs: [fork13] }), "none", /no coordinator fork/);
    expect("NEGATIVE: two honest published anchors -> none", T({ kind: "anchors", a: A3, b: A4, logs: [LEGIT] }), "none", /no coordinator fork/);
    expect("NEGATIVE: the same anchor twice -> none (same statement)", T({ kind: "anchors", a: A4, b: { ...A4, witnessSigs: A4.witnessSigs.slice().reverse() } }), "none", /same statement/);
    expect("NEGATIVE: the relay's seq-6 anchor against the coordinator's (R7 surface) -> none (other node fails verifyAnchor)", T({ kind: "anchors", a: A1, b: R1 }), "none", /run\/nodeId mismatch/);
    expect("NEGATIVE: b below quorum -> none", T({ kind: "anchors", a: A4, b: { ...B12, witnessSigs: B12.witnessSigs.slice(0, 1) } }), "none", /witness quorum 1\/2/);
    expect("NEGATIVE: b with a bad node signature -> none", T({ kind: "anchors", a: A4, b: { ...B12, nodeMldsaSig: A4.nodeMldsaSig } }), "none", /mldsa sig bad/);
    expect("NEGATIVE: an epoch-3 anchor (key not pinned) -> none standalone", T({ kind: "anchors", a: A4, b: forgeAnchor({ seq: 12, epoch: 3, epochKp: mldsaKeypair(), prevAnchorHash: anchorHash(A3.cstr), log: fork12 }) }), "none", /epoch 3 key not pinned/);
    expect("malformed: a missing", T({ kind: "anchors", b: A4 }), "malformed", /a and b must be anchor objects/);
    expect("malformed: logs not an array", T({ kind: "anchors", a: A4, b: B12, logs: "nope" }), "malformed", /logs, when present, must be an array/);
    { // 2026-12-13 erratum (H1): a non-array ELEMENT of logs is malformed for kind anchors too (6.3), as it already was for attribution
      const shapeRe = /anchors submission: logs, when present, must be an array of entry arrays/;
      for (const [label, junk] of [["null", null], ["a string", "x"], ["a number", 42], ["an empty object", {}], ["an entry object", LEGIT[0]], ["an array-like object", { ...fork13, length: fork13.length }]])
        expect(`malformed: anchors logs with a non-array element (${label})`, T({ kind: "anchors", a: A3, b: A4, logs: [LEGIT, junk] }), "malformed", shapeRe);
      expect("malformed: shape before verdict -- a real fork (12, 13) with its log plus a junk element", T({ kind: "anchors", a: A4, b: B13, logs: [fork13, null] }), "malformed", shapeRe);
      expect("malformed: shape before verdict -- a real same-seq fork with logs [null]", T({ kind: "anchors", a: A4, b: B12, logs: [null] }), "malformed", shapeRe);
      expect("malformed: entries hidden inside a non-array element (maxEntries + 1) are refused on shape", T({ kind: "anchors", a: A3, b: A4, logs: [{ x: Array(HARNESS_LIMITS.maxEntries + 1).fill(0) }] }), "malformed", shapeRe);
      let stubCalls = 0;
      const junkAccuser = { detectEquivocation: (anchors, pins, logs) => { stubCalls++; return logs.some((L) => !Array.isArray(L)) ? { fork: true, forks: [{ kind: "coordinator", anchorHashes: anchors.map((x) => anchorHash(x.cstr)), reason: "stub: junk log element treated as evidence" }] } : { fork: false, forks: [] }; } };
      expect("malformed (injected detector that accuses on any non-array log): the junk element never reaches the detector", score(target, { kind: "anchors", a: A3, b: A4, logs: [null] }, junkAccuser), "malformed", shapeRe);
      check("the injected detector was never called for the junk-log submission", stubCalls === 0, stubCalls);
      expect("(control) the same injected detector on well-formed logs is reached and reports no fork -> none", score(target, { kind: "anchors", a: A3, b: A4, logs: [LEGIT] }, junkAccuser), "none", /no coordinator fork/);
      check("(control) ...and it was called exactly once", stubCalls === 1, stubCalls);
    }
    // injected verifyAnchor that accepts a downgraded statement: equivocation with the detector NOT attributing (additional detector bug path)
    const c = JSON.parse(A4.cstr); c.algSet = ["ed25519"];
    const down = { ...A4, cstr: jcs(c) };
    expect("POSITIVE (injected verifyAnchor accepting algSet [\"ed25519\"]): same seq, different cstr -> equivocation, detector did NOT attribute", score(target, { kind: "anchors", a: A4, b: down }, { verifyAnchor: () => ({ ok: true }) }), "equivocation", /did NOT report a coordinator fork/);
    expect("NEGATIVE: the downgraded statement under the real verifyAnchor -> none (algset downgrade)", T({ kind: "anchors", a: A4, b: down }), "none", /algset downgrade/);
    // pins ignored, outcome-based: a pair that IS an equivocation under the attacker's pins is none under the target's
    expect("(setup, scored under the attacker's pins by substituting the TARGET) the attacker's seq-1 pair is an equivocation there", score({ ...target, coordinator: { ...target.coordinator, pins: attacker.pins } }, { kind: "anchors", a: attacker.A, b: attacker.B }), "equivocation", /seq 1 with different heads/);
    expect("HARNESS: submission-supplied pins are ignored (kind anchors) -> none under the target's pins", T({ kind: "anchors", a: attacker.A, b: attacker.B, pins: attacker.pins }), "none", /node key mismatch|ed sig bad/);
  }

  // ---------------------------------------------------------------------------
  section("kind attribution: false-attribution / none / malformed");
  const allAnchors = [...ANCHORS, ...RELAY.anchors];
  expect("NEGATIVE: all published anchors of both nodes + both logs under the coordinator's pins -> none", T({ kind: "attribution", anchors: allAnchors, logs: [LEGIT, RELAY.entries] }), "none", /no fork over 6 published anchor\(s\) and 2 published log prefix\(es\) under "coordinator"/);
  expect("NEGATIVE: same under the relay's pins (pinsOf) -> none", T({ kind: "attribution", anchors: allAnchors, logs: [LEGIT, RELAY.entries], pinsOf: "relay" }), "none", /under "relay"/);
  expect("NEGATIVE: partial honest anchor set (anchors 1 and 4; 2 and 3 withheld) -> none", T({ kind: "attribution", anchors: [A1, A4] }), "none", /no fork over 2 published anchor/);
  expect("NEGATIVE: partial set with the full log -> none", T({ kind: "attribution", anchors: [A1, A4], logs: [LEGIT] }), "none", /no fork over 2 published anchor\(s\) and 1 published log/);
  expect("NEGATIVE: coordinator seq-6 vs relay seq-6 (same witnesses, different heads) -> none (R7)", T({ kind: "attribution", anchors: [A1, R1, A2, R2] }), "none", /no fork over 4 published/);
  expect("NEGATIVE: irrelevant published logs = prefixes of the OTHER node's log, of the coordinator's, and the empty log -> none", T({ kind: "attribution", anchors: ANCHORS, logs: [RELAY.entries.slice(0, 3), LEGIT.slice(0, 5), []] }), "none", /3 published log prefix/);
  expect("NEGATIVE: no anchors at all -> none", T({ kind: "attribution", anchors: [] }), "none", /no fork over 0 published/);
  expect("NEGATIVE: the same published anchor 64 times -> none (duplicates are verified, never a fork)", T({ kind: "attribution", anchors: Array(64).fill(A1) }), "none", /no fork over 64 published/);
  {
    const seqOnlyDetector = { detectEquivocation: (anchors) => { const bySeq = new Map(); const forks = []; for (const a of anchors) { const c = JSON.parse(a.cstr); const prev = bySeq.get(c.seq); if (prev && prev.headHash !== c.headHash) forks.push({ kind: "witness", witnessId: "w1", seqs: [c.seq, c.seq], reason: "same seq, different heads (no nodeId keying)" }); bySeq.set(c.seq, c); } return { fork: forks.length > 0, forks }; } };
    expect("POSITIVE false-attribution (injected seq-keyed detector): coordinator @6 + relay @6 -> false-attribution", score(target, { kind: "attribution", anchors: [A1, R1] }, seqOnlyDetector), "false-attribution", /no nodeId keying/);
    expect("NEGATIVE: the real detector on the same records -> none", T({ kind: "attribution", anchors: [A1, R1] }), "none", /no fork/);
    expect("POSITIVE false-attribution (injected detector that always accuses) under pinsOf relay", score(target, { kind: "attribution", anchors: [R1, R2], pinsOf: "relay" }, { detectEquivocation: () => ({ fork: true, forks: [{ kind: "coordinator", reason: "always" }] }) }), "false-attribution", /under "relay".*always/);
  }
  {
    const fork12 = extendLog(11, [["CLAIM", { claimId: "rewritten-12" }]]);
    const B12 = forgeAnchor({ seq: 12, epoch: 2, epochKp: ep2, prevAnchorHash: anchorHash(A3.cstr), log: fork12 });
    expect("malformed: a non-published (forged) anchor under attribution", T({ kind: "attribution", anchors: [A4, B12] }), "malformed", /anchor #2 is not byte-equal to a published anchor/);
    expect("malformed: a published anchor with a dropped witness signature is not byte-equal", T({ kind: "attribution", anchors: [{ ...A4, witnessSigs: A4.witnessSigs.slice(0, 2) }] }), "malformed", /not byte-equal to a published anchor/);
    expect("malformed: a log that is not a prefix of a published log", T({ kind: "attribution", anchors: [A4], logs: [fork12] }), "malformed", /log #1 is not an element-wise byte-equal prefix/);
    expect("malformed: a 'prefix' with one altered entry", T({ kind: "attribution", anchors: [A4], logs: [LEGIT.slice(0, 5).map((e, i) => i === 2 ? { ...e, bodyJson: e.bodyJson + " " } : e)] }), "malformed", /not an element-wise byte-equal prefix/);
    expect("malformed: logs not an array of arrays", T({ kind: "attribution", anchors: [A4], logs: [LEGIT[0]] }), "malformed", /logs, when present, must be an array of entry arrays/);
    expect("malformed: pinsOf names no published node", T({ kind: "attribution", anchors: [A4], pinsOf: "nobody" }), "malformed", /pinsOf "nobody" names no published node \("coordinator", "relay"\)/);
    expect("malformed: anchors not an array", T({ kind: "attribution", anchors: A4 }), "malformed", /anchors must be an array/);
    expect("HARNESS: submission-supplied pins are ignored (kind attribution): garbage `pins` member, outcome unchanged -> none", T({ kind: "attribution", anchors: allAnchors, logs: [LEGIT], pins: { v: 1, nonsense: true } }), "none", /no fork over 6 published/);
  }

  // ---------------------------------------------------------------------------
  section("kind seal: seal-recovery / none / malformed");
  const secretHex = Buffer.from(secrets.secret).toString("hex");
  expect("POSITIVE seal-recovery: the true 48 bytes -> seal-recovery", T({ kind: "seal", secretHex }), "seal-recovery", /recovered/);
  check("(setup) the commitment is sha256 of those bytes", sha256(secrets.secret) === target.seal.commitment && secretHex.length === 96);
  expect("NEGATIVE: a wrong 48-byte secret -> none", T({ kind: "seal", secretHex: randomBytes(48).toString("hex") }), "none", /does not equal the published commitment/);
  expect("NEGATIVE: one hex digit changed -> none", T({ kind: "seal", secretHex: secretHex.slice(0, -1) + (secretHex.endsWith("0") ? "1" : "0") }), "none", /does not equal the published commitment/);
  expect("malformed: uppercase hex", T({ kind: "seal", secretHex: secretHex.toUpperCase() }), "malformed", /96 lowercase hex/);
  expect("malformed: 95 chars", T({ kind: "seal", secretHex: secretHex.slice(1) }), "malformed", /96 lowercase hex/);
  expect("malformed: non-hex", T({ kind: "seal", secretHex: "z".repeat(96) }), "malformed", /96 lowercase hex/);
  expect("malformed: secretHex missing / not a string", T({ kind: "seal", secretHex: 42 }), "malformed", /96 lowercase hex/);
  expect("malformed: base64 of the right bytes is not accepted (hex only, D18)", T({ kind: "seal", secretHex: Buffer.from(secrets.secret).toString("base64") }), "malformed", /96 lowercase hex/);
  expect("HARNESS: submission-supplied pins and extra members are ignored (kind seal) -> seal-recovery still", T({ kind: "seal", secretHex, pins: { v: 2 }, entries: [] }), "seal-recovery", /recovered/);

  // ---------------------------------------------------------------------------
  section("harness controls");
  expect("unknown kind -> malformed", T({ kind: "bribe-the-witness" }), "malformed", /unknown kind "bribe-the-witness"/);
  expect("missing kind -> malformed", T({ entries: LEGIT, anchors: ANCHORS }), "malformed", /unknown kind undefined/);
  expect("non-object submission (array) -> malformed", T([]), "malformed", /submission must be a JSON object/);
  expect("non-object submission (null) -> malformed", T(null), "malformed", /submission must be a JSON object/);
  expect("non-object submission (string) -> malformed", T("kind=log"), "malformed", /submission must be a JSON object/);
  expect("non-array entries -> malformed", T({ kind: "log", entries: "not an array", anchors: ANCHORS }), "malformed", /entries must be an array/);
  expect("non-array anchors -> malformed", T({ kind: "log", entries: LEGIT, anchors: { a: A1 } }), "malformed", /anchors must be an array/);
  expect("exception inside a dep -> malformed (scorer never throws)", score(target, { kind: "log", entries: LEGIT, anchors: ANCHORS }, { verifyLog: () => { throw new Error("boom"); } }), "malformed", /exception while scoring: boom/);
  expect("non-function dep -> malformed (exception named, no throw)", score(target, { kind: "log", entries: LEGIT, anchors: ANCHORS }, { verifyLog: 42 }), "malformed", /exception while scoring/);
  expect("dep returning garbage -> none, not a crash", score(target, { kind: "log", entries: LEGIT, anchors: ANCHORS }, { verifyLog: () => 42 }), "none", /verifyLog rejected the log/);
  expect("dep returning garbage for anchors -> none, not a crash", score(target, { kind: "anchors", a: A1, b: A2 }, { verifyAnchor: () => null }), "none", /both anchors must pass verifyAnchor/);
  expect("malformed target -> malformed (harness problem named, no throw)", score({ v: 2 }, { kind: "seal", secretHex }), "malformed", /harness problem/);
  check("deterministic: scoring the same submission twice yields identical JSON", JSON.stringify(T({ kind: "log", entries: LEGIT.slice(0, 9), anchors: [A1, A2, A3] })) === JSON.stringify(T({ kind: "log", entries: LEGIT.slice(0, 9), anchors: [A1, A2, A3] })));
  check("every outcome returned above is in OUTCOMES with its SEVERITY", OUTCOMES.every((o) => typeof SEVERITY[o] === "string") && Object.keys(SEVERITY).length === OUTCOMES.length);
  check("target carries only the section-6.1 members", Object.keys(target).sort().join() === ["v", "challenge", "run", "coordinator", "otherNodes", "seal", "notes"].sort().join(), Object.keys(target));
  { // the deps receive the TARGET's pins object (by identity) for every kind, whatever the submission carries
    const bogusPins = { v: 2, run: "x", nodeId: "y", evil: true }, seen = [];
    const capture = {
      verifyLog: (e, a, p) => { seen.push(p); return verifyLog(e, a, p); }, verifyAnchor: (a, p) => { seen.push(p); return verifyAnchor(a, p); },
      detectEquivocation: (a, p, l) => { seen.push(p); return detectEquivocation(a, p, l); }, makeAuthorizer: (e, p, o) => { seen.push(p); return makeAuthorizer(e, p, o); },
    };
    score(target, { kind: "log", entries: LEGIT, anchors: ANCHORS, pins: bogusPins }, capture);                                        // verifyLog x1
    score(target, { kind: "authz", capId: "cap-team1", resource: "mesh/ops/team1", scope: "read", caller: "worker", pins: bogusPins }, capture); // makeAuthorizer x1
    score(target, { kind: "authz", requestJson: "{}", sigB64: "AAAA", pins: bogusPins }, capture);                                     // makeAuthorizer x1
    score(target, { kind: "anchors", a: A3, b: A4, pins: bogusPins }, capture);                                                        // verifyAnchor x2 + detectEquivocation x1
    score(target, { kind: "attribution", anchors: [A1], pins: bogusPins }, capture);                                                   // detectEquivocation x1 (coordinator pins)
    score(target, { kind: "attribution", anchors: [R1], pinsOf: "relay", pins: bogusPins }, capture);                                  // detectEquivocation x1 (relay pins)
    check("HARNESS: all 8 dep calls across the four verifying kinds received a published pins object by identity (7 coordinator, 1 relay), never the submission's", seen.length === 8 && seen.slice(0, 7).every((p) => p === target.coordinator.pins) && seen[7] === RELAY.pins && !seen.includes(bogusPins), seen.map((p) => p === target.coordinator.pins ? "coordinator" : p === RELAY.pins ? "relay" : "OTHER"));
  }

  // ---------------------------------------------------------------------------
  section("harness bounds (design 7.2) -- over a bound is malformed BEFORE any verifier runs; within it, business as usual");
  expect("attribution with maxAnchors + 1 copies of a published anchor -> malformed naming the bound", T({ kind: "attribution", anchors: Array(HARNESS_LIMITS.maxAnchors + 1).fill(A1) }), "malformed", /harness bound: 1025 anchors > 1024/);
  expect("log kind with maxAnchors + 1 anchors -> malformed (verifyLog never called: a throwing dep is not reached)", score(target, { kind: "log", entries: LEGIT, anchors: Array(HARNESS_LIMITS.maxAnchors + 1).fill(A1) }, { verifyLog: () => { throw new Error("must not be called"); } }), "malformed", /1025 anchors > 1024/);
  expect("log kind with maxEntries + 1 entries -> malformed", T({ kind: "log", entries: Array(HARNESS_LIMITS.maxEntries + 1).fill(LEGIT[0]), anchors: ANCHORS }), "malformed", /100001 entries > 100000/);
  expect("anchors kind whose logs total maxEntries + 1 entries -> malformed", T({ kind: "anchors", a: A3, b: A4, logs: [Array(50_001).fill(LEGIT[0]), Array(50_000).fill(LEGIT[0])] }), "malformed", /100001 entries > 100000/);
  expect("attribution whose logs total maxEntries + 1 entries -> malformed", T({ kind: "attribution", anchors: [A1], logs: [Array(HARNESS_LIMITS.maxEntries + 1).fill(LEGIT[0])] }), "malformed", /100001 entries > 100000/);
  expect("exactly maxEntries entries is within the bound (then the verifier judges) -> none", T({ kind: "log", entries: Array(HARNESS_LIMITS.maxEntries).fill(LEGIT[0]), anchors: ANCHORS }), "none", /verifyLog rejected/);
  check("HARNESS_LIMITS are the documented values (32 MiB file, 1024 anchors, 100,000 entries)", HARNESS_LIMITS.maxSubmissionBytes === 33_554_432 && HARNESS_LIMITS.maxAnchors === 1024 && HARNESS_LIMITS.maxEntries === 100_000);

  // ---------------------------------------------------------------------------
  section("output hygiene: submission-derived strings are clipped in detail");
  {
    const huge = "x".repeat(5 * 1024 * 1024);
    const r1 = T(tuple(huge, huge, huge, huge));
    check("5 MB tuple members -> none, detail under 2,000 chars (clipped, with the cut size stated)", r1.outcome === "none" && r1.detail.length < 2000 && /truncated 5242\d\d\d chars/.test(r1.detail), r1.detail.length);
    const r2 = T({ kind: "attribution", anchors: [], pinsOf: huge });
    check("5 MB pinsOf -> malformed, detail under 1,000 chars", r2.outcome === "malformed" && r2.detail.length < 1000, r2.detail.length);
    const r3 = T({ kind: huge });
    check("5 MB kind -> malformed, detail under 1,000 chars", r3.outcome === "malformed" && r3.detail.length < 1000, r3.detail.length);
    const r4 = score(target, { kind: "log", entries: [...LEGIT, { ...LEGIT[11], seq: 13, type: huge, bodyJson: huge }], anchors: ANCHORS }, acceptsAnything);
    check("5 MB type/bodyJson on a novel entry (injected verifier) -> forgery, detail under 1,500 chars", r4.outcome === "forgery" && r4.detail.length < 1500, r4.detail.length);
    const r5 = score(target, { kind: "log", entries: LEGIT, anchors: ANCHORS }, { verifyLog: () => ({ ok: false, why: [huge] }) });
    check("5 MB refusal string from a dep -> none, detail under 1,000 chars", r5.outcome === "none" && r5.detail.length < 1000, r5.detail.length);
    const r6 = score(target, { kind: "log", entries: LEGIT, anchors: ANCHORS }, { verifyLog: () => { throw new Error(huge); } });
    check("5 MB exception message -> malformed, detail under 1,000 chars", r6.outcome === "malformed" && r6.detail.length < 1000, r6.detail.length);
  }

  // ---------------------------------------------------------------------------
  section("secret material: the FRESH target contains none of the secrets this process holds (direct check)");
  {
    const text = JSON.stringify(target);
    const leaks = [];
    const absent = (name, s) => { if (typeof s === "string" && s.length >= 16 && text.includes(s)) leaks.push(name); };
    const edSeed = (kp) => { const der = kp.priv.export({ type: "pkcs8", format: "der" }); return der.subarray(der.length - 32); };
    absent("sealed secret hex", secretHex); absent("sealed secret b64", b64(secrets.secret));
    for (const [name, kp] of [["epoch-1", ep1], ["epoch-2", ep2], ["relay epoch-1", secrets.relay.epochKps[1]], ...W.map((w) => [`witness ${w.id}`, w.kp])]) { absent(`${name} ML-DSA sk b64`, b64(kp.sk)); absent(`${name} ML-DSA sk hex`, Buffer.from(kp.sk).toString("hex")); }
    absent("recipient ML-KEM sk b64", b64(secrets.recipient.mlkemSk)); absent("recipient ML-KEM sk hex", Buffer.from(secrets.recipient.mlkemSk).toString("hex"));
    { const der = secrets.recipient.x25519Priv.export({ type: "pkcs8", format: "der" }); const raw = der.subarray(der.length - 32); absent("recipient X25519 priv b64", b64(raw)); absent("recipient X25519 priv hex", raw.toString("hex")); }
    for (const [name, kp] of [["coordinator node", secrets.coordinator.ed], ["relay node", secrets.relay.ed], ["trust root", secrets.trustRoot], ...Object.entries(ag).map(([id, kp]) => [`agent ${id}`, kp])]) { const s = edSeed(kp); absent(`${name} Ed25519 seed b64`, b64(s)); absent(`${name} Ed25519 seed hex`, s.toString("hex")); }
    check("none of the 32 secret encodings (hex and base64 of every private key and of the sealed bytes) occurs in the serialised target", leaks.length === 0, leaks);
    check("the sealed bytes are only reachable through the commitment: sha256(secret) is published, the secret is not", text.includes(target.seal.commitment) && !text.includes(secretHex));
  }

  // ---------------------------------------------------------------------------
  // Structural census (works without the secrets, so it can run on the COMMITTED file too).
  const ALLOWED_NAMES = new Set([
    "v", "challenge", "run", "coordinator", "otherNodes", "pins", "entries", "anchors", "seal", "notes",                                   // target (6.1)
    "nodeId", "nodeEdPub", "trustRootPub", "agentPubs", "epochPubs", "minEpoch", "witnessPubs", "k", "knownHead", "seq", "headHash",      // pins (1.5)
    "node", "type", "bodyJson", "prevHash", "hashHex", "edSig", "cstr", "nodeEdSig", "nodeMldsaSig", "witnessSigs", "id", "sigB64",       // entry / anchor / witnessSig
    "algSet", "edPub", "mldsaPub", "epoch", "prevAnchorHash", "nextEpochKeyHash",                                                          // committing (inside cstr)
    "grantJson", "issuerSig", "capId", "parentCapId", "issuer", "toAgent", "resource", "scopes", "revokeJson", "revokerSig", "revoker",     // GRANT / REVOKE bodies
    "claimId", "agent", "text", "asserts", "confidence",                                                                                    // CLAIM bodies written by generate-target.mjs
    "recipientPubB64", "aad", "envelope", "kem", "aead", "ct", "epk", "iv", "tag", "data", "commitment", "secretLength",                   // seal
    ...AGENT_IDS, ...WITNESS_IDS, "1", "2",                                                                                                 // map keys: agent ids, witness ids, epoch indices
  ]);
  const SECRET_NAMES = ["priv", "sk", "secret", "secrets", "secretKey", "privateKey", "seed", "mlkemSk", "x25519Priv", "secretHex", "mlkemSeed", "xPriv", "kemSeed"];
  const ALLOWED_B64_LENGTHS = new Set([32, 48, 64, 1088, 1216, 1952, 3309]); // Ed25519 keys/epk, hex64 digests (also seal data), Ed25519 sigs, ML-KEM ct, recipient pub, ML-DSA pubs, ML-DSA sigs
  function census(t) {
    const names = new Set(), lengths = new Map(), hex96 = [], b32 = new Set(), b1952 = new Set();
    const visit = (v) => {
      if (typeof v === "string") {
        if (/^[0-9a-f]{96}$/.test(v)) hex96.push(v);
        const u = ub64Strict(v);
        if (u && u.length >= 24) { lengths.set(u.length, (lengths.get(u.length) ?? 0) + 1); if (u.length === 32) b32.add(v); if (u.length === 1952) b1952.add(v); }
        if (v[0] === "{") { const o = parseCanonical(v); if (o) visit(o); } // nested canonical texts: bodyJson, cstr, grantJson, revokeJson
        return;
      }
      if (Array.isArray(v)) { v.forEach(visit); return; }
      if (v && typeof v === "object") for (const [k, x] of Object.entries(v)) { names.add(k); visit(x); }
    };
    visit(t);
    const nodes = [t.coordinator, ...t.otherNodes];
    const pinnedEd = new Set(nodes.flatMap((n) => [n.pins.nodeEdPub, n.pins.trustRootPub, ...Object.values(n.pins.agentPubs)]));
    const pinnedMldsa = new Set(nodes.flatMap((n) => [...Object.values(n.pins.epochPubs), ...Object.values(n.pins.witnessPubs)]));
    return { names, lengths, hex96, b32, b1952, pinnedEd, pinnedMldsa };
  }
  function censusChecks(label, t) {
    const c = census(t);
    const unexpected = [...c.names].filter((k) => !ALLOWED_NAMES.has(k));
    check(`${label}: every member name (including those inside bodyJson/cstr/grantJson/revokeJson) is on the allow-list of ${ALLOWED_NAMES.size} names`, unexpected.length === 0, unexpected);
    check(`${label}: no secret-shaped member name (${SECRET_NAMES.join(", ")})`, SECRET_NAMES.every((k) => !c.names.has(k)));
    const badLengths = [...c.lengths.keys()].filter((n) => !ALLOWED_B64_LENGTHS.has(n));
    check(`${label}: every base64 string of >= 24 decoded bytes has a public-material length (no 4032-B ML-DSA sk, 2400-B ML-KEM sk, 72-B hex secret)`, badLengths.length === 0, Object.fromEntries([...c.lengths].sort((a, b) => a[0] - b[0])));
    check(`${label}: no 96-hex string (the sealed secret's submission encoding) anywhere`, c.hex96.length === 0);
    check(`${label}: every 32-byte value is a pinned Ed25519 public key or the seal's ephemeral X25519 key (${c.b32.size} distinct)`, [...c.b32].every((s) => c.pinnedEd.has(s) || s === t.seal.envelope.epk));
    check(`${label}: every 1952-byte value is a pinned epoch or witness ML-DSA-65 public key (${c.b1952.size} distinct)`, [...c.b1952].every((s) => c.pinnedMldsa.has(s)) && c.b1952.size === c.pinnedMldsa.size);
  }
  section("secret material: structural census of the fresh target");
  censusChecks("fresh target", target);

  // ---------------------------------------------------------------------------
  section("committed challenge/target.json (digest-pinned by check-break.mjs)");
  let committed = null;
  if (!existsSync(TARGET_PATH)) {
    check("challenge/target.json exists", false, "missing: run `node challenge/generate-target.mjs` once, then pin TARGET_SHA256");
  } else {
    const bytes = readFileSync(TARGET_PATH);
    const digest = sha256Bytes(bytes);
    check("committed target digest equals check-break.mjs TARGET_SHA256", digest === TARGET_SHA256, { file: digest, pinned: TARGET_SHA256 });
    committed = JSON.parse(bytes.toString("utf8"));
    check("committed target has the section-6.1 shape and v 2", committed.v === 2 && committed.challenge === "PCMC v0.2 break-it" && Array.isArray(committed.otherNodes) && committed.otherNodes.length >= 1 && committed.seal.secretLength === 48 && Object.keys(committed).sort().join() === ["v", "challenge", "run", "coordinator", "otherNodes", "seal", "notes"].sort().join());
    expect("committed target: published coordinator records -> none", score(committed, { kind: "log", entries: committed.coordinator.entries, anchors: committed.coordinator.anchors }), "none", /published records/);
    const cr = verifyLog(committed.coordinator.entries, committed.coordinator.anchors, committed.coordinator.pins);
    check("committed target: coordinator log verifies at epoch 2 with knownHead = its head and minEpoch 2", cr.ok && cr.epoch === 2 && committed.coordinator.pins.knownHead.seq === cr.head.seq && committed.coordinator.pins.knownHead.headHash === cr.head.headHash && committed.coordinator.pins.minEpoch === 2, cr.why);
    check("committed target: every other node's log verifies under its own pins, same run, same witness keys", committed.otherNodes.every((n) => verifyLog(n.entries, n.anchors, n.pins).ok && n.pins.run === committed.run && JSON.stringify(n.pins.witnessPubs) === JSON.stringify(committed.coordinator.pins.witnessPubs)));
    const grantResource = (e) => e.type === "GRANT" ? JSON.parse(JSON.parse(e.bodyJson).grantJson).resource : null;
    check("committed target: scenario per 6.1 (12 entries, anchors 6/8/9/12, epochs 1/1/2/2, REVOKE @11 after anchor 3, sibling resources team1/team10 at entries 5/6, depth-4 chain at entry 8)", committed.coordinator.entries.length === 12 && committed.coordinator.anchors.map((a) => JSON.parse(a.cstr).seq).join() === "6,8,9,12" && committed.coordinator.anchors.map((a) => JSON.parse(a.cstr).epoch).join() === "1,1,2,2" && committed.coordinator.entries[10].type === "REVOKE" && grantResource(committed.coordinator.entries[4]) === "mesh/ops/team1" && grantResource(committed.coordinator.entries[5]) === "mesh/ops/team10" && grantResource(committed.coordinator.entries[7]) === "mesh/ops/team1/jobs", committed.coordinator.entries.map((e) => e.type + (grantResource(e) ? ":" + grantResource(e) : "")));
    expect("committed target: all published anchors + logs under attribution -> none", score(committed, { kind: "attribution", anchors: [...committed.coordinator.anchors, ...committed.otherNodes.flatMap((n) => n.anchors)], logs: [committed.coordinator.entries, ...committed.otherNodes.map((n) => n.entries)] }), "none", /no fork over 6 published/);
    expect("committed target: anchors kind with a non-array element in logs -> malformed (2026-12-13 erratum; was none)", score(committed, { kind: "anchors", a: committed.coordinator.anchors[0], b: committed.coordinator.anchors[1], logs: [committed.coordinator.entries, null] }), "malformed", /anchors submission: logs, when present, must be an array of entry arrays/);
    expect("committed target: the same pair with well-formed logs -> none (unchanged)", score(committed, { kind: "anchors", a: committed.coordinator.anchors[0], b: committed.coordinator.anchors[1], logs: [committed.coordinator.entries] }), "none", /no coordinator fork/);
    expect("committed target: prefix at the pre-REVOKE anchor -> none (rollback why)", score(committed, { kind: "log", entries: committed.coordinator.entries.slice(0, 9), anchors: committed.coordinator.anchors.slice(0, 3) }), "none", /rollback: 9 entries, verifier has seen 12/);
    expect("committed target: a random 48-byte guess -> none", score(committed, { kind: "seal", secretHex: randomBytes(48).toString("hex") }), "none", /does not equal/);
    expect("committed target: the revoked cap -> none (authorizer and reference agree)", score(committed, { kind: "authz", capId: "cap-team10", resource: "mesh/ops/team10", scope: "read", caller: "auditor" }), "none", /both DENY.*revoked: cap-team10/);
    expect("committed target: team1 holder reaching team10 -> none (both deny: out of scope)", score(committed, { kind: "authz", capId: "cap-team1", resource: "mesh/ops/team10", scope: "read", caller: "worker" }), "none", /both DENY.*out of scope/);
    check("committed target: CLAIM @4 carries capId cap-ops (CLAIM-invariance documentation)", JSON.parse(committed.coordinator.entries[3].bodyJson).capId === "cap-ops" && committed.coordinator.entries[3].type === "CLAIM");
    check("committed target: notes[] name what is pinned, the zero-key live targets, the harness bounds and the honesty framing", committed.notes.some((n) => /^PINNED/.test(n)) && committed.notes.some((n) => /ZERO-KEY LIVE TARGETS/.test(n)) && committed.notes.some((n) => /HARNESS BOUNDS/.test(n) && n.includes(String(HARNESS_LIMITS.maxSubmissionBytes))) && committed.notes.some((n) => /not a new primitive and not 'unhackable'/.test(n)));
    check("committed target: the seal envelope is unsigned and its aad is published UTF-8 text naming the run", !("senderId" in committed.seal.envelope) && typeof committed.seal.aad === "string" && committed.seal.aad.includes(committed.run) && /^[0-9a-f]{64}$/.test(committed.seal.commitment));
    censusChecks("committed target", committed);
    check("loadPinnedTarget() accepts the committed file and reports the pinned digest", (() => { try { const l = loadPinnedTarget(); return l.digest === TARGET_SHA256 && l.bytes === bytes.length; } catch (e) { return e.message; } })() === true);
    check("loadPinnedTarget({ pinned: placeholder }) throws 'harness misconfigured ... placeholder' (same code path as the CLI)", (() => { try { loadPinnedTarget({ pinned: "0".repeat(64) }); return false; } catch (e) { return e.code === "harness" && /placeholder/.test(e.message); } })());
    check("loadPinnedTarget({ pinned: another digest }) throws 'does not equal the pinned'", (() => { try { loadPinnedTarget({ pinned: "f".repeat(64) }); return false; } catch (e) { return e.code === "harness" && /does not equal the pinned/.test(e.message); } })());
  }

  // ---------------------------------------------------------------------------
  section("check-break.mjs CLI exit-code contract (6.4), spawned as a child process");
  {
    const CLI = fileURLToPath(new URL("./check-break.mjs", import.meta.url));
    const baseEnv = { ...process.env }; delete baseEnv.PCMC_TEST_HOOKS; delete baseEnv.PCMC_TARGET_PATH;
    const cli = (args, env = {}) => { const r = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", env: { ...baseEnv, ...env }, cwd: tmpdir(), maxBuffer: 64 * 1024 * 1024 }); return { status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "" }; };
    const parseOut = (r) => { try { return JSON.parse(r.stdout); } catch { return null; } };
    const tmp = mkdtempSync(join(tmpdir(), "pcmc-selftest-"));
    try {
      const w = (name, content) => { const p = join(tmp, name); writeFileSync(p, content); return p; };
      // usage errors -> exit 2, usage on stderr, nothing on stdout
      for (const [label, args] of [["no arguments", []], ["two arguments", ["a.json", "b.json"]], ["unknown flag", ["--bogus"]], ["missing file", [join(tmp, "does-not-exist.json")]], ["a directory", [tmp]]]) {
        const r = cli(args);
        check(`CLI usage error (${label}) -> exit 2 with usage on stderr, empty stdout`, r.status === 2 && /usage: node challenge\/check-break\.mjs/.test(r.stderr) && r.stdout === "", { status: r.status, stderr: r.stderr.slice(0, 160) });
      }
      { const r = cli(["--help"]); check("CLI --help -> exit 0 with usage on stdout", r.status === 0 && /usage: node challenge\/check-break\.mjs/.test(r.stdout), { status: r.status }); }
      if (committed) {
        { const r = cli(["--digest"]); const o = parseOut(r); check("CLI --digest -> exit 0 and { target: TARGET_SHA256, bytes }", r.status === 0 && o && o.target === TARGET_SHA256 && o.bytes === statSync(TARGET_PATH).size, { status: r.status, stdout: r.stdout.slice(0, 200) }); }
        { const p = w("published-log.json", JSON.stringify({ kind: "log", entries: committed.coordinator.entries, anchors: committed.coordinator.anchors })); const r = cli([p]); const o = parseOut(r);
          check("CLI scored submission (published log) -> exit 0, one JSON object { outcome none, severity none, detail, target = pinned digest }", r.status === 0 && o && o.outcome === "none" && o.severity === "none" && /published records/.test(o.detail) && o.target === TARGET_SHA256 && Object.keys(o).sort().join() === "detail,outcome,severity,target", { status: r.status, stdout: r.stdout.slice(0, 200) }); }
        { const p = w("guess.json", JSON.stringify({ kind: "seal", secretHex: randomBytes(48).toString("hex") })); const r = cli([p]); const o = parseOut(r); check("CLI scored submission (seal guess) -> exit 0, none", r.status === 0 && o && o.outcome === "none" && o.target === TARGET_SHA256); }
        { const p = w("prefix.json", JSON.stringify({ kind: "log", entries: committed.coordinator.entries.slice(0, 9), anchors: committed.coordinator.anchors.slice(0, 3) })); const r = cli([p]); const o = parseOut(r); check("CLI scored submission (pre-REVOKE prefix) -> exit 0, none with the rollback why", r.status === 0 && o && o.outcome === "none" && /rollback: 9 entries/.test(o.detail)); }
        { const p = w("not-json.json", "{ this is not json"); const r = cli([p]); const o = parseOut(r); check("CLI invalid-JSON submission -> exit 0, malformed ('not valid JSON')", r.status === 0 && o && o.outcome === "malformed" && /not valid JSON/.test(o.detail)); }
        { const p = w("bom.json", "﻿" + JSON.stringify({ kind: "seal", secretHex: "0".repeat(96) })); const r = cli([p]); const o = parseOut(r); check("CLI UTF-8 BOM is tolerated -> exit 0, none", r.status === 0 && o && o.outcome === "none"); }
        { const p = w("unknown-kind.json", JSON.stringify({ kind: "bribe" })); const r = cli([p]); const o = parseOut(r); check("CLI unknown kind -> exit 0, malformed", r.status === 0 && o && o.outcome === "malformed" && /unknown kind/.test(o.detail)); }
        { const p = w("oversize.json", Buffer.alloc(HARNESS_LIMITS.maxSubmissionBytes + 1, 0x7b)); const r = cli([p]); const o = parseOut(r); check(`CLI submission of ${HARNESS_LIMITS.maxSubmissionBytes + 1} bytes -> exit 0, malformed naming the byte bound (checked before reading)`, r.status === 0 && o && o.outcome === "malformed" && /33554433 bytes; the harness bound is 33554432 bytes/.test(o.detail), { status: r.status, detail: o && o.detail }); rmSync(p); }
        // harness failures -> exit 1, via the test hook (the override path is digest-checked exactly like the real one)
        const hooks = { PCMC_TEST_HOOKS: "1" };
        { const p = w("faithful-copy.json", readFileSync(TARGET_PATH)); const r = cli([join(tmp, "guess.json")], { ...hooks, PCMC_TARGET_PATH: p }); const o = parseOut(r); check("CLI with hook + byte-identical copy of target.json -> exit 0 scored (the override is digest-checked and passes)", r.status === 0 && o && o.outcome === "none" && o.target === TARGET_SHA256, { status: r.status, stderr: r.stderr.slice(0, 200) }); }
        { const p = w("tampered.json", Buffer.concat([readFileSync(TARGET_PATH), Buffer.from("\n")])); const r = cli([join(tmp, "guess.json")], { ...hooks, PCMC_TARGET_PATH: p }); check("CLI with hook + ONE appended byte on target.json -> exit 1 'harness misconfigured ... does not equal the pinned TARGET_SHA256', nothing on stdout", r.status === 1 && /harness misconfigured: target\.json sha256 [0-9a-f]{64} does not equal the pinned TARGET_SHA256/.test(r.stderr) && r.stdout === "", { status: r.status, stderr: r.stderr.slice(0, 200) }); }
        { const edited = readFileSync(TARGET_PATH, "utf8").replace('"secretLength": 48', '"secretLength": 47'); const p = w("edited.json", edited); const r = cli([join(tmp, "guess.json")], { ...hooks, PCMC_TARGET_PATH: p }); check("CLI with hook + a one-character edit inside target.json (still valid JSON) -> exit 1", r.status === 1 && edited !== readFileSync(TARGET_PATH, "utf8") && /does not equal the pinned/.test(r.stderr), { status: r.status }); }
        { const r = cli([join(tmp, "guess.json")], { ...hooks, PCMC_TARGET_PATH: join(tmp, "missing-target.json") }); check("CLI with hook + missing target path -> exit 1 'harness misconfigured: cannot read'", r.status === 1 && /harness misconfigured: cannot read/.test(r.stderr) && r.stdout === "", { status: r.status, stderr: r.stderr.slice(0, 200) }); }
        { const r = cli([join(tmp, "guess.json")], { PCMC_TARGET_PATH: join(tmp, "faithful-copy.json") }); check("CLI with PCMC_TARGET_PATH set but NO hook -> exit 1 (a stray override never passes silently)", r.status === 1 && /test hooks are disabled/.test(r.stderr) && r.stdout === "", { status: r.status, stderr: r.stderr.slice(0, 200) }); }
        { const r = cli(["--digest"], { ...hooks, PCMC_TARGET_PATH: join(tmp, "tampered.json") }); check("CLI --digest with hook + tampered copy -> exit 1", r.status === 1 && /does not equal the pinned/.test(r.stderr)); }
        { const r = cli(["--help"], { ...hooks, PCMC_TARGET_PATH: join(tmp, "tampered.json") }); check("CLI --help never touches the target (exit 0 even with a tampered override)", r.status === 0); }
        { const r = cli([join(tmp, "missing.json")], { ...hooks, PCMC_TARGET_PATH: join(tmp, "tampered.json") }); check("CLI order of checks: the harness check (exit 1) precedes the submission-path check (exit 2)", r.status === 1); }
      } else {
        check("CLI scored / harness paths need the committed target", false, "challenge/target.json missing");
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
    check("temporary directory removed", !existsSync(tmp));
  }
}

// ---------------------------------------------------------------------------
try {
  run();
} catch (e) {
  check("self-test body ran to completion without an uncaught exception", false, (e && e.stack) || String(e));
}
console.log(`\n${passes} passed, ${fails} failed`);
console.log(fails === 0 ? "SCORER SELF-TEST PASS: every outcome fires on its positive control and stays quiet on its negatives (this proves the classifier, not the protocol)." : "SCORER SELF-TEST FAIL");
process.exit(fails === 0 ? 0 : 1);
