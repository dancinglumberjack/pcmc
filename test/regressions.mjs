// =============================================================================
// PCMC v0.2 — test/regressions.mjs : one executable check per review finding
// =============================================================================
// Ids: F01..F16 from docs/TRIAGE-2026-12-06.md (three AI-assistant reviews triaged against v0.1),
//      R1..R22 from docs/V0.2-DESIGN.md §0. Each id gets a POSITIVE CONTROL (the honest counterpart
//      is accepted by the same code path) and the ATTACK (rejected, asserting on the reason src gives).
//
// WHAT THIS FILE PROVES
//   * For every executable finding id, the v0.2 reference implementation (src/pcmc.mjs, src/seal.mjs)
//     accepts the honest construction and rejects / flags / attributes the reviewed attack, with the
//     reason string the code emits. Attack artefacts are produced by src builders, by the two insider
//     helpers below (forgeAnchor, forkFrom: an attacker who holds the node key, an epoch key and witness
//     keys), or by the two builder-bypass helpers (rawGrant, rawAuthz: genuinely signed records that the
//     validating builders refuse to construct). Every assertion runs a src verifier (verifyLog,
//     verifyAnchor, verifyPins, makeAuthorizer, detectEquivocation, makeWitness().cosign, open); nothing
//     is asserted about data the test merely constructed (the one constant pin, R17's TAG table, says so).
//   * The checks are regression guards: an id that was NOT_REPRODUCED in v0.1 (F10, F11, F12) is still
//     exercised so the defence stays pinned.
// WHAT IT DOES NOT PROVE
//   * Security of the primitives (SHA-256, Ed25519, ML-DSA-65, ML-KEM-768, X25519, AES-256-GCM).
//   * Anything outside the stated model (design §7): there is no freshness source beyond the
//     verifier's own ratcheted state (the stateless-verifier residual is printed, not hidden); f = 0
//     Byzantine witnesses; classical (Ed25519) hop signatures; key erasure (R21, N/A).
//   * Cross-language interoperability (R11, N/A: needs the Python verifier). F08 covers the Node half:
//     RFC 8785 test vectors and the stored-canonical-bytes rule.
//   * That the composition is "unhackable". PCMC is a composition of standard primitives, not a new
//     primitive. A test proves what it exercises, nothing more.
// DETERMINISM
//   Every long-term key is derived from sha256("PCMC/v2-regressions|<label>") (see seedOf). ML-DSA
//   signatures use FIPS-204 deterministic mode. Authz nonces are fixed. Only seal() draws fresh
//   ephemeral randomness (library behaviour; the verdicts do not depend on it).
// HOW ATTACK ARTEFACTS ARE BUILT
//   src builders validate and THROW on malformed input (makeGrant "bad resource", makeAuthzRequest "bad
//   nonce"), so a verifier-side rejection of such a record cannot be reached through them. Those records
//   are hand-built by rawGrant() / rawAuthz() below (JCS of the exact schema + the principal's real
//   signature under the src TAG), which is what an attacker who bypasses the builders would do.
// OUTPUT CONTRACT
//   One line per check. An id whose block aborted before any check ran is reported as a FAIL for that id
//   (never silently counted as covered). The summary names the failing ids and says how many of the
//   failures are documented DEFECT checks; exit code 1 on any FAIL.
// DEFECTS FOUND BY THIS FILE (both FIXED in v0.2 before the handoff; the checks now guard the fix — design §0.4)
//   F04: makeNode(nodeId, run, { pins }) accepted pins that fail verifyPins (e.g. k=2 of n=4); the
//        append policy then silently did nothing (makeAuthorizer emits no warnings when pins are
//        invalid), so an honest node believed it enforced policy while appending GRANTs the verifier-
//        side authorizer ignores. Low severity: verifiers were unaffected. Now: makeNode throws.
//   R18: a stateful witness refused a rotation commitment to its CURRENT epoch key, but not one that
//        pointed back to a PREVIOUS epoch key (its persisted state carried only the current key);
//        verifyLog refused both. Now: the witness persists every key the log used and refuses both.
// RESIDUALS (printed as "residual" checks that assert the ACTUAL behaviour; not failures)
//   F01: a verifier with no persisted state accepts an authentic earlier prefix (design §2.4/§7).
//
// MAPPING  id -> what is checked -> src function(s)
//   F01 rollback to an earlier anchor resurrects a later-revoked cap -> verifyLog ("stale:", "rollback:"), ratchetPins, makeAuthorizer
//   R1  freshness pins: fork / rollback vs knownHead, honest extension still accepted   -> verifyLog, ratchetPins, detectEquivocation
//   F02 query side: sibling-boundary and ".." queries, 32-segment / 512-char limits at the boundary; hop side: child "mesh/zoneA/deployX" under "mesh/zoneA/deploy" void, ".." child ignored -> makeAuthorizer.authorize (isResource, covers), chainProblem, grantProblem
//   R2  attenuation hop: team1 -> team10 child is void, ".."/"*"/trailing-slash child (hand-built) ignored, append policy refuses both kinds -> makeAuthorizer (chainProblem, grantProblem), makeNode append policy
//   F03 REVOKE of the root denies every descendant; the authorizer's revoked set names only the root -> makeAuthorizer (ancestorsOf + revoked)
//   R3  REVOKE of a middle cap, leaf-only REVOKE, REVOKE before GRANT (set semantics) -> makeAuthorizer
//   F04 2k > n enforced by every verifier; disjoint quorums cannot both reach k; DEFECT builder fail-open -> verifyPins, verifyLog, verifyAnchor, makeAuthorizer, detectEquivocation, makeNode
//   R4  with 2k > n any two quorums intersect: the shared witnesses are named; honest witness refuses -> detectEquivocation, makeWitness().cosign
//   F05 stateful witness refuses a conflicting history at a different seq             -> makeWitness().cosign
//   R5  detector: cross-seq fork via supplied log / via anchor chain; no verdict without evidence -> detectEquivocation
//   F06 dropping the epoch-1 anchor / rewriting from genesis under epoch 2 is rejected -> verifyLog (stepEpoch, anchor binding)
//   R6  anchor chain: no removal from the front or middle, no reorder, no duplicate; a re-pointed cstr fails its node signature standalone and the chain inside verifyLog -> verifyLog ("anchor chain break"), verifyAnchor ("ed sig bad")
//   F07 empty log is rejected                                                          -> verifyLog ("no entries" / "no anchors")
//   R10 pins are consulted first, hostile pins never accepted vacuously                 -> verifyLog, verifyPins
//   F08 canonical bytes: RFC 8785 vectors; stored bodyJson is what is hashed; non-canonical bodyJson rejected -> jcs, parseCanonical, verifyLog
//   R11 N/A (cross-language half needs the Python verifier)
//   F09 seal: AAD is supplied by the recipient, header bound                           -> seal, open
//   R13 seal: sender authentication fails closed both ways, sender bound into the key -> seal, open
//   R14 seal: 16-byte GCM tag enforced, every tamper fails; low-order ephemeral key refused at the X25519 derivation -> open
//   F10 duplicate / relabelled / non-string witness ids never count toward quorum; more records than pinned witnesses refused -> verifyAnchor (countWitnessSigs), verifyLog
//   F11 prototype-polluting identifiers and hostile shapes: no acceptance, no throw; phantom ids bounded by n; honest input on the same functions accepted / a genuine fork still detected -> verifyAnchor, verifyLog, makeAuthorizer, detectEquivocation, makeWitness().cosign
//   F12 Ed25519 domain separation: anchor sig never verifies as entry sig and vice versa -> edVerify, verifyLog, verifyAnchor
//   R17 ML-DSA domain separation with ONE key in two roles; TAG table pinned (constant pin); pins separate roles -> mldsaVerify, witnessSign, verifyPins
//   F13 strict base64 for signatures: byte-identical non-canonical encodings rejected  -> ub64Strict, edVerify, mldsaVerify, verifyLog, verifyAnchor
//   R12 strict base64 for keys (pins and committing object); small-order / non-canonical Ed25519 points are not keys -> verifyPins, validateCommitting, verifyAnchor, isEdPub, edVerify
//   F14 key-bound hops: issuer must be the parent holder, roots need the trust-root key, caller must be the holder -> makeAuthorizer, makeNode append policy
//   R15 proof of possession: authorizeSigned (signature, nonce length / strict base64 via hand-built requests, replay, head binding, fail-closed without a cache) -> makeAuthorizer.authorizeSigned, makeAuthzRequest
//   F15 REVOKE: any well-formed bound REVOKE revokes; unattributed ones are flagged and refused at append -> makeAuthorizer, makeNode append policy
//   R16 revoker identity: trust-root / issuers in the chain / holder are attributed, others are not -> makeAuthorizer
//   F16 two honest nodes sharing witnesses never cause a false accusation              -> detectEquivocation
//   R7  detector keyed on (run,nodeId): other nodes' anchors and unsigned artefacts are ignored -> detectEquivocation
//   R8  two attribution kinds: coordinator (regardless of witnesses) and witness        -> detectEquivocation
//   R9  entry.run / entry.node are in the hash preimage and checked at every seq        -> verifyLog, entryPreimage
//   R18 pre-rotation: commitment-derived keys (independently recomputed), closed epochs, skipped epochs, pin mismatch, key-reuse commitments refused (stepEpoch) -> makeWitness().cosign, verifyLog, verifyAnchor
//   R19 duplicate capId voids every GRANT with that id and its descendants; an IGNORED duplicate does not -> makeAuthorizer, makeNode append policy
//   R20 duplicate witness keys / witness key = epoch key / duplicate epoch keys rejected -> verifyPins, verifyAnchor
//   R21 N/A (erasure in a GC'd runtime is not testable here)
//   R22 N/A (vacuous S5 dropped; replaced by the challenge seal-recovery condition)
// =============================================================================

import {
  makeNode, makeWitness, makeAnchor, mldsaKeypair, edKeypair, verifyLog, verifyPins, verifyAnchor, ratchetPins,
  makeGrant, makeRevoke, makeAuthorizer, makeAuthzRequest, detectEquivocation, buildCommitting, validateCommitting,
  jcs, edSign, edVerify, mldsaSign, mldsaVerify, witnessSign, anchorHash, genesisAnchor, genesisEntry, entryPreimage,
  nextEpochKeyHash, ub64Strict, sha256, TAG,
} from "../src/pcmc.mjs";
import { kemKeypair, seal, open, SEAL_LEN } from "../src/seal.mjs";
import { createHash } from "node:crypto"; // independent recomputation of src hashes (R18)

// ---------------------------------------------------------------------------- harness
const ALL_IDS = [...Array.from({ length: 16 }, (_, i) => `F${String(i + 1).padStart(2, "0")}`), ...Array.from({ length: 22 }, (_, i) => `R${i + 1}`)];
let nPass = 0, nFail = 0, nNA = 0, nDefectFail = 0;
const perId = new Map(), failedIds = new Set(), naIds = [];
const oneLine = (s) => s.replace(/\s*\r?\n\s*/g, " | ");
const show = (d) => { if (d === undefined) return ""; if (typeof d === "string") return d; try { return JSON.stringify(d); } catch { return String(d); } };
const trunc = (s) => (s.length > 480 ? s.slice(0, 480) + "..." : s);
function check(id, name, cond, detail) {
  perId.set(id, (perId.get(id) || 0) + 1);
  if (cond === true) { nPass++; console.log(`PASS ${id} ${name}`); }
  else {
    nFail++; failedIds.add(id); if (/^DEFECT\b/.test(name)) nDefectFail++;
    console.log(`FAIL ${id} ${name}  ${trunc(oneLine(show(detail !== undefined ? detail : cond)))}`);
  }
}
function na(id, reason) { nNA++; naIds.push(id); perId.set(id, (perId.get(id) || 0) + 1); console.log(`N/A ${id} ${reason}`); }
/** Runs one finding's checks; an exception is one FAIL line (message + the first stack frame, one line). */
function block(id, fn) { try { fn(); } catch (e) { check(id, "block threw (test or src error)", false, String((e && e.stack) || e).split("\n").slice(0, 2).map((s) => s.trim()).join(" @ ")); } }
const whyOf = (r) => (r && Array.isArray(r.why) ? r.why.join(" | ") : r && typeof r.why === "string" ? r.why : show(r));
const rejects = (r, regex) => (r && r.ok === false && regex.test(whyOf(r)) ? true : `expected ok:false matching /${regex.source}/, got ${show(r && { ok: r.ok, why: r.why })}`);
const accepts = (r) => (r && r.ok === true ? true : `expected ok:true, got ${show(r && { ok: r.ok, why: r.why })}`);
// validateCommitting returns { c } on success and { why } on failure (no ok flag).
const whyIs = (r, regex) => (r && r.c === undefined && typeof r.why === "string" && regex.test(r.why) ? true : `expected {why} matching /${regex.source}/, got ${show(r)}`);
const denies = (r, regex) => (r && r.allow === false && regex.test(r.why) ? true : `expected allow:false matching /${regex.source}/, got ${show(r && { allow: r.allow, why: r.why })}`);
const allows = (r) => (r && r.allow === true ? true : `expected allow:true, got ${show(r && { allow: r.allow, why: r.why })}`);
const all = (...xs) => { const bad = xs.find((x) => x !== true); return bad === undefined ? true : bad; };
const throwsWith = (fn, regex) => { try { fn(); return `expected a throw matching /${regex.source}/; did not throw`; } catch (e) { return regex.test(e.message) ? true : `threw "${e.message}", expected /${regex.source}/`; } };
const noThrow = (fn) => { try { fn(); return true; } catch (e) { return `threw: ${e.message}`; } };
const hasWarning = (ws, regex) => (Array.isArray(ws) && ws.some((w) => regex.test(w)) ? true : `no warning matches /${regex.source}/ in ${show(ws)}`);

// ---------------------------------------------------------------------------- principals (seeded)
const RUN = "reg-run", NODE = "n1", K = 2;
const seedOf = (label) => new Uint8Array(Buffer.from(sha256("PCMC/v2-regressions|" + label), "hex"));
const ed = (label) => edKeypair(seedOf(label));
const ml = (label) => mldsaKeypair(seedOf(label));
const trustRoot = ed("trust-root");
const AGENTS = { orchestrator: ed("agent|orchestrator"), worker: ed("agent|worker"), deployer: ed("agent|deployer"), intruder: ed("agent|intruder") };
const AGENT_PUBS = Object.fromEntries(Object.entries(AGENTS).map(([id, kp]) => [id, kp.pubB64]));
// TOFU is a test convenience; the reference witness defaults to tofu=false and deployments configure trustOrigin (design §3.2).
const mkWitnesses = (label, ids) => ids.map((id) => makeWitness(id, { seed: seedOf(`${label}|witness|${id}`), deterministic: true, tofu: true }));
const pinsFor = (node, { epochPubs, witnesses, k = K, minEpoch = 1, knownHead = null }) => ({
  v: 2, run: node.run, nodeId: node.nodeId, nodeEdPub: node.ed.pubB64, trustRootPub: trustRoot.pubB64, agentPubs: { ...AGENT_PUBS },
  epochPubs, minEpoch, witnessPubs: Object.fromEntries(witnesses.map((w) => [w.id, w.pubB64])), k, knownHead,
});
/** A node with its own seeded key, three (or n) seeded witnesses, four epoch keys, pins pinning epoch 1, and helpers. */
function scenario(label, { policy = true, nWitnesses = 3, k = K, nodeId = NODE } = {}) {
  const witnesses = mkWitnesses(label, Array.from({ length: nWitnesses }, (_, i) => `w${i + 1}`));
  const [ep1, ep2, ep3, ep4] = [1, 2, 3, 4].map((i) => ml(`${label}|epoch${i}`));
  const nodeKey = ed(`${label}|node`);
  const probe = makeNode(nodeId, RUN, { ed: nodeKey }); // only to compute pins that carry this node's key
  const pins = pinsFor(probe, { epochPubs: { "1": ep1.pubB64 }, witnesses, k });
  const node = makeNode(nodeId, RUN, { ed: nodeKey, pins: policy ? pins : null });
  const grant = (args, priv) => makeGrant({ run: RUN, nodeId, ...args }, priv);
  const revoke = (args, priv) => makeRevoke({ run: RUN, nodeId, ...args }, priv);
  const anchor = (opts) => makeAnchor(node, { witnesses, k, deterministic: true, ...opts });
  const loose = () => makeNode(nodeId, RUN, { ed: nodeKey }); // same key, NO append policy: lets bad records into a log
  return { node, pins, witnesses, ep1, ep2, ep3, ep4, nodeKey, grant, revoke, anchor, loose };
}
const ROOT = (S, extra = {}) => S.grant({ capId: "cap-root", parentCapId: null, issuer: "trust-root", toAgent: "orchestrator", resource: "*", scopes: ["read", "write", "deploy"], ...extra }, trustRoot.priv);
const WORKER = (S, extra = {}) => S.grant({ capId: "cap-worker", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "worker", resource: "mesh/zoneA", scopes: ["read", "write"], ...extra }, AGENTS.orchestrator.priv);
const DEPLOY = (S) => S.grant({ capId: "cap-deploy", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "deployer", resource: "mesh/zoneA/deploy", scopes: ["deploy"] }, AGENTS.orchestrator.priv);
const CHILD = (S) => S.grant({ capId: "cap-child", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "worker", resource: "mesh/a", scopes: ["read"] }, AGENTS.orchestrator.priv);
const GRANDCHILD = (S) => S.grant({ capId: "cap-grandchild", parentCapId: "cap-child", issuer: "worker", toAgent: "deployer", resource: "mesh/a/b", scopes: ["read"] }, AGENTS.worker.priv);

// ---------------------------------------------------------------------------- insider helpers
/** INSIDER MODEL: an attacker holding the node Ed25519 key, an epoch ML-DSA key and the listed witness keys forges an anchor. */
function forgeAnchor(node, { seq, epoch, epochKp, prevAnchorHash, next = null, log, signers = [] }) {
  const c = buildCommitting({ run: node.run, nodeId: node.nodeId, edPub: node.ed.pubB64, mldsaPub: epochKp.pubB64, epoch, seq, headHash: log[seq - 1].hashHex, prevAnchorHash, nextEpochKeyHash: next });
  const cstr = jcs(c);
  return { cstr, nodeEdSig: edSign(node.ed.priv, TAG.anchorEd + cstr), nodeMldsaSig: mldsaSign(epochKp.sk, TAG.anchorNode + cstr, { deterministic: true }), witnessSigs: signers.map((w) => ({ id: w.id, sigB64: witnessSign(w.kp, cstr, { deterministic: true }) })) };
}
/** INSIDER MODEL: rewind the real node to `seq` and append CLAIMs with ITS key (an alternative history); restore afterwards. */
function forkFrom(node, seq, claims) {
  const saved = node.entries.slice(); node.entries.length = seq;
  for (const c of claims) node.append("CLAIM", { claimId: c });
  const out = node.entries.slice(); node.entries.length = 0; for (const e of saved) node.entries.push(e);
  return out;
}
const reqOf = (a) => ({ cstr: a.cstr, nodeEdSig: a.nodeEdSig, nodeMldsaSig: a.nodeMldsaSig });
const ids = (a) => a.witnessSigs.map((w) => w.id).sort().join();
const authz = (az, cap, res, scope, caller) => az.authorize(cap, res, scope, caller);
/** BUILDER BYPASS: a GRANT body with the exact SCHEMA.grant members, genuinely signed by `priv` under TAG.grant, for records makeGrant() refuses to build. */
const rawGrant = ({ run = RUN, nodeId = NODE, capId, parentCapId, issuer, toAgent, resource, scopes }, priv) => { const grantJson = jcs({ v: 2, run, nodeId, capId, parentCapId, issuer, toAgent, resource, scopes }); return { grantJson, issuerSig: edSign(priv, TAG.grant + grantJson) }; };
/** BUILDER BYPASS: an authz request with the exact SCHEMA.authz members, genuinely signed by `priv` under TAG.authz, for requests makeAuthzRequest() refuses to build. */
const rawAuthz = ({ run = RUN, nodeId = NODE, capId, resource, scope, caller, nonce, headSeq, headHash }, priv) => { const requestJson = jcs({ v: 2, run, nodeId, capId, resource, scope, caller, nonce, headSeq, headHash }); return { requestJson, sigB64: edSign(priv, TAG.authz + requestJson) }; };

// =============================================================================
// F01 / R1 — rollback and freshness
// =============================================================================
block("F01", () => {
  const S = scenario("F01"); const { node, pins } = S;
  node.append("CLAIM", { claimId: "c1" }); node.append("GRANT", ROOT(S)); node.append("GRANT", WORKER(S));
  const A1 = S.anchor({ epoch: 1, epochKp: S.ep1, rotateTo: S.ep2 });                                        // seq 3, closes epoch 1
  node.append("REVOKE", S.revoke({ capId: "cap-worker", revoker: "orchestrator" }, AGENTS.orchestrator.priv)); // seq 4
  S.anchor({ epoch: 2, epochKp: S.ep2 });                                                                     // seq 4
  const LOG = node.entries.slice(), ANCH = node.anchors.slice();
  const full = verifyLog(LOG, ANCH, pins);
  check("F01", "control: honest two-epoch log verifies (epoch 2)", all(accepts(full), full.epoch === 2 ? true : `epoch ${full.epoch}`));
  check("F01", "control: over the full log the REVOKE at seq 4 denies cap-worker", denies(authz(makeAuthorizer(LOG, pins), "cap-worker", "mesh/zoneA/x", "read", "worker"), /^revoked: cap-worker$/));
  const prefix = LOG.slice(0, 3);
  check("F01", "residual (documented non-claim, design §2.4/§7): a verifier with NO state accepts the authentic epoch-1 prefix", accepts(verifyLog(prefix, [A1], pins)));
  check("F01", "residual: ...and inside that prefix the revoked cap is live again", allows(authz(makeAuthorizer(prefix, pins), "cap-worker", "mesh/zoneA/x", "read", "worker")));
  const ratch = ratchetPins(pins, full);
  check("F01", "ratchetPins persists knownHead=4 and minEpoch=2", ratch.knownHead.seq === 4 && ratch.knownHead.headHash === LOG[3].hashHex && ratch.minEpoch === 2, ratch.knownHead);
  check("F01", "ATTACK rollback to the earlier anchor vs the ratcheted verifier -> stale epoch", rejects(verifyLog(prefix, [A1], ratch), /^stale: last anchor is epoch 1, verifier requires at least epoch 2$/));
  check("F01", "ATTACK rollback vs knownHead alone (minEpoch 1) -> rollback", rejects(verifyLog(prefix, [A1], { ...pins, knownHead: full.head }), /^rollback: 3 entries, verifier has seen 4$/));
  check("F01", "control: the honest full log is accepted by the ratcheted verifier", accepts(verifyLog(LOG, ANCH, ratch)));
  check("F01", "control: the ratcheted authorizer still denies the revoked cap", denies(authz(makeAuthorizer(LOG, ratch), "cap-worker", "mesh/zoneA/x", "read", "worker"), /^revoked: cap-worker$/));
});

block("R1", () => {
  const S = scenario("R1"); const { node, pins, witnesses } = S;
  node.append("CLAIM", { claimId: "c1" }); node.append("CLAIM", { claimId: "c2" });
  const A1 = S.anchor({ epoch: 1, epochKp: S.ep1 });  // seq 2
  node.append("CLAIM", { claimId: "c3" });
  const A2 = S.anchor({ epoch: 1, epochKp: S.ep1 });  // seq 3
  const LOG = node.entries.slice(), ANCH = node.anchors.slice();
  const full = verifyLog(LOG, ANCH, pins);
  check("R1", "control: honest log verifies", accepts(full));
  const ratch = ratchetPins(pins, full);
  const forkLog = forkFrom(node, 2, ["c3-rewritten"]);
  const Bad = forgeAnchor(node, { seq: 3, epoch: 1, epochKp: S.ep1, prevAnchorHash: anchorHash(A1.cstr), log: forkLog, signers: witnesses });
  check("R1", "insider fork at seq 3 (node key + epoch key + all witness keys) passes a STATELESS verifier: inside the model", accepts(verifyLog(forkLog, [A1, Bad], pins)));
  check("R1", "ATTACK the same fork vs the ratcheted verifier -> fork", rejects(verifyLog(forkLog, [A1, Bad], ratch), /^fork: entry @3 differs from the head the verifier has seen$/));
  check("R1", "ATTACK a shorter authentic prefix vs the ratcheted verifier -> rollback", rejects(verifyLog(LOG.slice(0, 2), [A1], ratch), /^rollback: 2 entries, verifier has seen 3$/));
  check("R1", "control: the honest log vs the ratcheted verifier is accepted", accepts(verifyLog(LOG, ANCH, ratch)));
  node.append("CLAIM", { claimId: "c4" }); S.anchor({ epoch: 1, epochKp: S.ep1 });
  const ext = verifyLog(node.entries, node.anchors, ratch);
  check("R1", "control: an honest EXTENSION (seq 4) is accepted by the ratcheted verifier (knownHead is a prefix rule, not a pin of the tip)", all(accepts(ext), ext.head.seq === 4 ? true : `head ${ext.head.seq}`));
  check("R1", "ratchetPins ignores a failed verification (state only advances on ok)", ratchetPins(ratch, { ok: false, why: ["x"] }) === ratch);
  const d = detectEquivocation([A1, A2, Bad], pins, [LOG, forkLog]);
  check("R1", "the fork is attributed to the coordinator by the detector", d.fork === true && d.forks.some((f) => f.kind === "coordinator" && f.seq === 3), d.forks);
});

// =============================================================================
// F02 / R2 — resource matching
// =============================================================================
block("F02", () => {
  const S = scenario("F02"); const { node, pins } = S;
  node.append("GRANT", ROOT(S)); node.append("GRANT", WORKER(S)); node.append("GRANT", DEPLOY(S));
  S.anchor({ epoch: 1, epochKp: S.ep1 });
  check("F02", "control: honest authority log verifies", accepts(verifyLog(node.entries, node.anchors, pins)));
  const az = makeAuthorizer(node.entries, pins);
  check("F02", "control: exact resource mesh/zoneA/deploy allowed", allows(authz(az, "cap-deploy", "mesh/zoneA/deploy", "deploy", "deployer")));
  check("F02", "control: segment child mesh/zoneA/deploy/blue allowed", allows(authz(az, "cap-deploy", "mesh/zoneA/deploy/blue", "deploy", "deployer")));
  check("F02", "ATTACK sibling boundary mesh/zoneA/deployEVIL -> out of scope", denies(authz(az, "cap-deploy", "mesh/zoneA/deployEVIL", "deploy", "deployer"), /^out of scope$/));
  check("F02", "ATTACK sibling boundary mesh/zoneA/deploy-admin/secrets -> out of scope", denies(authz(az, "cap-deploy", "mesh/zoneA/deploy-admin/secrets", "deploy", "deployer"), /^out of scope$/));
  check("F02", "ATTACK traversal mesh/zoneA/../zoneB/x -> bad resource", denies(authz(az, "cap-worker", "mesh/zoneA/../zoneB/x", "read", "worker"), /^bad resource$/));
  for (const bad of ["mesh/zoneA/./x", "mesh//zoneA", "/mesh/zoneA", "mesh/zoneA/", "mesh\\zoneA", "*", "", "mesh/zone A"]) {
    check("F02", `ATTACK non-canonical query ${JSON.stringify(bad)} -> bad resource`, denies(authz(az, "cap-worker", bad, "read", "worker"), /^bad resource$/));
  }
  check("F02", "control: the canonical sibling mesh/zoneB/x is simply out of scope", denies(authz(az, "cap-worker", "mesh/zoneB/x", "read", "worker"), /^out of scope$/));
  // Limits at the boundary. Each negative exceeds exactly ONE limit so the rejection is attributable to it.
  const segs = (n) => "mesh/zoneA/" + Array(n - 2).fill("s").join("/"); // n segments under cap-worker's 2-segment resource
  check("F02", "control: a 32-segment resource (70 chars) is allowed", all(segs(32).split("/").length === 32 ? true : "bad fixture", allows(authz(az, "cap-worker", segs(32), "read", "worker"))));
  check("F02", "ATTACK a 33-segment resource (72 chars, under the 512-char limit) -> bad resource (segment limit)", all(segs(33).length < 512 ? true : "bad fixture", denies(authz(az, "cap-worker", segs(33), "read", "worker"), /^bad resource$/)));
  const chars = (n) => "mesh/zoneA/" + "x".repeat(n - 11); // n characters, 3 segments
  check("F02", "control: a 512-char resource (3 segments) is allowed", all(chars(512).length === 512 ? true : "bad fixture", allows(authz(az, "cap-worker", chars(512), "read", "worker"))));
  check("F02", "ATTACK a 513-char resource (3 segments) -> bad resource (length limit)", denies(authz(az, "cap-worker", chars(513), "read", "worker"), /^bad resource$/));
  // Hop side (triage B1/B2/B4): the same covers()/isResource() rules apply to a CHILD GRANT's resource.
  const L = S.loose(); L.append("GRANT", ROOT(S)); L.append("GRANT", WORKER(S)); L.append("GRANT", DEPLOY(S));                                                           // seq 1..3
  L.append("GRANT", S.grant({ capId: "cap-dblue", parentCapId: "cap-deploy", issuer: "deployer", toAgent: "intruder", resource: "mesh/zoneA/deploy/blue", scopes: ["deploy"] }, AGENTS.deployer.priv)); // seq 4: honest attenuation
  L.append("GRANT", S.grant({ capId: "cap-dx", parentCapId: "cap-deploy", issuer: "deployer", toAgent: "intruder", resource: "mesh/zoneA/deployX", scopes: ["deploy"] }, AGENTS.deployer.priv));       // seq 5: string prefix, not a segment child
  L.append("GRANT", rawGrant({ capId: "cap-dots", parentCapId: "cap-worker", issuer: "worker", toAgent: "intruder", resource: "mesh/zoneA/../zoneB", scopes: ["read"] }, AGENTS.worker.priv));         // seq 6: ".." inside a child GRANT (builder refuses; hand-built)
  const azH = makeAuthorizer(L.entries, pins);
  check("F02", "control (hop): the segment-aligned child mesh/zoneA/deploy/blue is valid and authorizes below itself", allows(authz(azH, "cap-dblue", "mesh/zoneA/deploy/blue/x", "deploy", "intruder")));
  check("F02", "ATTACK (hop): child mesh/zoneA/deployX under mesh/zoneA/deploy is VOID: resource escalation", all(hasWarning(azH.warnings, /^GRANT cap-dx @5 void: resource escalation$/), denies(authz(azH, "cap-dx", "mesh/zoneA/deployX/anything", "deploy", "intruder"), /^void grant: resource escalation$/)));
  check("F02", "ATTACK (hop): child with '..' in its resource is IGNORED: bad resource, and confers nothing", all(hasWarning(azH.warnings, /^GRANT @6 ignored: bad resource$/), denies(authz(azH, "cap-dots", "mesh/zoneB", "read", "intruder"), /^no such capability$/)));
});

block("R2", () => {
  const S = scenario("R2"); const L = S.loose();
  const T1 = S.grant({ capId: "cap-t1", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "worker", resource: "team1", scopes: ["read"] }, AGENTS.orchestrator.priv);
  const child = (capId, resource) => S.grant({ capId, parentCapId: "cap-t1", issuer: "worker", toAgent: "intruder", resource, scopes: ["read"] }, AGENTS.worker.priv);
  // makeGrant() refuses non-canonical resources ("makeGrant: bad resource"), so these three are hand-built and genuinely worker-signed.
  const rawChild = (capId, resource) => rawGrant({ capId, parentCapId: "cap-t1", issuer: "worker", toAgent: "intruder", resource, scopes: ["read"] }, AGENTS.worker.priv);
  check("R2", "the builder refuses the non-canonical child resources an attacker must hand-build", all(throwsWith(() => child("x", "team1/../team2"), /^makeGrant: bad resource$/), throwsWith(() => child("x", "*"), /^makeGrant: bad resource$/), throwsWith(() => child("x", "team1/"), /^makeGrant: bad resource$/)));
  L.append("GRANT", ROOT(S)); L.append("GRANT", T1);
  L.append("GRANT", child("cap-t1sub", "team1/sub"));        // seq 3: honest attenuation
  L.append("GRANT", child("cap-t10", "team10"));             // seq 4: string prefix, not a segment child (a valid resource, so the builder allows it; the HOP rule must catch it)
  L.append("GRANT", rawChild("cap-dots", "team1/../team2")); // seq 5
  L.append("GRANT", rawChild("cap-star", "*"));              // seq 6: wildcard below the root
  L.append("GRANT", rawChild("cap-slash", "team1/"));        // seq 7: trailing slash
  const az = makeAuthorizer(L.entries, S.pins);
  check("R2", "control: segment-aligned child team1/sub is valid and authorizes team1/sub/x", allows(authz(az, "cap-t1sub", "team1/sub/x", "read", "intruder")));
  check("R2", "ATTACK child resource team10 under team1 is VOID: resource escalation", denies(authz(az, "cap-t10", "team10", "read", "intruder"), /^void grant: resource escalation$/));
  check("R2", "ATTACK ...with the warning naming the hop", hasWarning(az.warnings, /^GRANT cap-t10 @4 void: resource escalation$/));
  for (const [id, seq] of [["cap-dots", 5], ["cap-star", 6], ["cap-slash", 7]]) {
    check("R2", `ATTACK child GRANT ${id} with a non-canonical resource is IGNORED: bad resource`, hasWarning(az.warnings, new RegExp(`^GRANT @${seq} ignored: bad resource$`)));
    check("R2", `ATTACK ...and ${id} confers nothing`, denies(authz(az, id, "team1", "read", "intruder"), /^no such capability$/));
  }
  check("R2", "ATTACK query team10 against the team1 grant -> out of scope", denies(authz(az, "cap-t1", "team10", "read", "worker"), /^out of scope$/));
  check("R2", "control: query team1/sub/x against the team1 grant is allowed", allows(authz(az, "cap-t1", "team1/sub/x", "read", "worker")));
  S.node.append("GRANT", ROOT(S)); S.node.append("GRANT", T1);
  check("R2", "policy node refuses the team10 child at append time", throwsWith(() => S.node.append("GRANT", child("cap-t10", "team10")), /^append policy: GRANT cap-t10 @3 void: resource escalation$/));
  check("R2", "policy node refuses the hand-built '..' child at append time", throwsWith(() => S.node.append("GRANT", rawChild("cap-dots", "team1/../team2")), /^append policy: GRANT @3 ignored: bad resource$/));
  check("R2", "control: policy node accepts the team1/sub child", noThrow(() => S.node.append("GRANT", child("cap-t1sub", "team1/sub"))));
});

// =============================================================================
// F03 / R3 — revocation propagates to descendants
// =============================================================================
block("F03", () => {
  const S = scenario("F03"); const { node, pins } = S;
  node.append("GRANT", ROOT(S)); node.append("GRANT", CHILD(S)); node.append("GRANT", GRANDCHILD(S));
  const az0 = makeAuthorizer(node.entries, pins);
  check("F03", "control: root, child and grandchild all authorize before any REVOKE", all(allows(authz(az0, "cap-root", "mesh/a", "read", "orchestrator")), allows(authz(az0, "cap-child", "mesh/a/x", "read", "worker")), allows(authz(az0, "cap-grandchild", "mesh/a/b/x", "read", "deployer"))));
  node.append("REVOKE", S.revoke({ capId: "cap-root", revoker: "trust-root" }, trustRoot.priv));
  const az1 = makeAuthorizer(node.entries, pins);
  check("F03", "the trust-root REVOKE is attributed (no warnings)", az1.warnings.length === 0, az1.warnings);
  check("F03", "root denied: revoked: cap-root", denies(authz(az1, "cap-root", "mesh/a", "read", "orchestrator"), /^revoked: cap-root$/));
  check("F03", "ATTACK child (named by no REVOKE) is denied through its revoked ancestor", denies(authz(az1, "cap-child", "mesh/a/x", "read", "worker"), /^revoked: cap-root$/));
  check("F03", "ATTACK grandchild is denied through its revoked ancestor", denies(authz(az1, "cap-grandchild", "mesh/a/b/x", "read", "deployer"), /^revoked: cap-root$/));
  check("F03", "the authorizer's revoked set names ONLY cap-root: the descendants are denied through the chain, not by a REVOKE of their own", [...az1.revoked].join() === "cap-root" && az1.grants.has("cap-child") && az1.grants.has("cap-grandchild"), [...az1.revoked]);
});

block("R3", () => {
  const chain = (label) => { const S = scenario(label); S.node.append("GRANT", ROOT(S)); S.node.append("GRANT", CHILD(S)); S.node.append("GRANT", GRANDCHILD(S)); return S; };
  const S1 = chain("R3a");
  S1.node.append("REVOKE", S1.revoke({ capId: "cap-child", revoker: "orchestrator" }, AGENTS.orchestrator.priv));
  const az1 = makeAuthorizer(S1.node.entries, S1.pins);
  check("R3", "control: revocation never propagates upward (root still allowed after the middle cap is revoked)", allows(authz(az1, "cap-root", "mesh/a", "read", "orchestrator")));
  check("R3", "middle cap denied: revoked: cap-child", denies(authz(az1, "cap-child", "mesh/a/x", "read", "worker"), /^revoked: cap-child$/));
  check("R3", "ATTACK leaf under the revoked middle cap denied", denies(authz(az1, "cap-grandchild", "mesh/a/b/x", "read", "deployer"), /^revoked: cap-child$/));
  check("R3", "the issuer's REVOKE is attributed (no warnings)", az1.warnings.length === 0, az1.warnings);
  const S2 = chain("R3b");
  S2.node.append("REVOKE", S2.revoke({ capId: "cap-grandchild", revoker: "deployer" }, AGENTS.deployer.priv)); // the holder revokes its own cap
  const az2 = makeAuthorizer(S2.node.entries, S2.pins);
  check("R3", "control: a leaf-only REVOKE leaves root and child allowed", all(allows(authz(az2, "cap-root", "mesh/a", "read", "orchestrator")), allows(authz(az2, "cap-child", "mesh/a/x", "read", "worker"))));
  check("R3", "leaf denied: revoked: cap-grandchild (holder REVOKE attributed)", all(denies(authz(az2, "cap-grandchild", "mesh/a/b/x", "read", "deployer"), /^revoked: cap-grandchild$/), az2.warnings.length === 0 ? true : show(az2.warnings)));
  const S3 = scenario("R3c"); const L = S3.loose();
  L.append("REVOKE", S3.revoke({ capId: "cap-child", revoker: "trust-root" }, trustRoot.priv)); // seq 1, before any GRANT
  L.append("GRANT", ROOT(S3)); L.append("GRANT", CHILD(S3));
  const az3 = makeAuthorizer(L.entries, S3.pins);
  check("R3", "set semantics: a REVOKE appended BEFORE the GRANT still revokes it", denies(authz(az3, "cap-child", "mesh/a/x", "read", "worker"), /^revoked: cap-child$/));
  check("R3", "control: ...and the root is unaffected", allows(authz(az3, "cap-root", "mesh/a", "read", "orchestrator")));
});

// =============================================================================
// F04 / R4 — quorum intersection
// =============================================================================
block("F04", () => {
  const S = scenario("F04", { policy: false, nWitnesses: 4, k: 2 });
  const bad = S.pins, good = { ...S.pins, k: 3 };
  check("F04", "ATTACK pins with k=2 of n=4 (disjoint quorums possible) are rejected", rejects(verifyPins(bad), /^pins: quorum intersection violated \(2k=4 <= n=4\)$/));
  check("F04", "control: k=3 of n=4 pins are valid", accepts(verifyPins(good)));
  S.node.append("CLAIM", { claimId: "c1" }); S.node.append("CLAIM", { claimId: "c2" });
  const A = S.anchor({ epoch: 1, epochKp: S.ep1, k: 3 });
  check("F04", "control: honest log verifies under k=3 of 4 (all four witnesses cosigned)", all(accepts(verifyLog(S.node.entries, [A], good)), A.witnessSigs.length === 4 ? true : ids(A)));
  check("F04", "verifyLog fails closed on the k=2/4 pins", rejects(verifyLog(S.node.entries, [A], bad), /^pins: quorum intersection violated/));
  check("F04", "verifyAnchor fails closed on the k=2/4 pins", rejects(verifyAnchor(A, bad), /^pins: quorum intersection violated/));
  check("F04", "makeAuthorizer fails closed on the k=2/4 pins", denies(authz(makeAuthorizer(S.node.entries, bad), "cap-root", "mesh", "read", "orchestrator"), /^pins: quorum intersection violated/));
  const d = detectEquivocation([A], bad);
  check("F04", "detectEquivocation gives no verdict on the k=2/4 pins and says why", d.fork === false && /quorum intersection violated/.test(d.why), d);
  const fork = forkFrom(S.node, 1, ["evil"]);
  const B = forgeAnchor(S.node, { seq: 2, epoch: 1, epochKp: S.ep1, prevAnchorHash: genesisAnchor(RUN, NODE), log: fork, signers: S.witnesses.slice(2) }); // {w3,w4}
  const A12 = { ...A, witnessSigs: A.witnessSigs.filter((w) => w.id === "w1" || w.id === "w2") };
  check("F04", "ATTACK disjoint 2-quorums {w1,w2} / {w3,w4} at one seq: neither reaches k=3", all(rejects(verifyAnchor(A12, good), /^witness quorum 2\/3$/), rejects(verifyAnchor(B, good), /^witness quorum 2\/3$/)));
  check("F04", "control: the full honest anchor reaches quorum under k=3", accepts(verifyAnchor(A, good)));
  check("F04", "the detector still names the coordinator for the same-seq fork (both anchors node-signed)", detectEquivocation([A12, B], good).forks.some((f) => f.kind === "coordinator" && f.seq === 2));
  const forgedRoot = S.grant({ capId: "evil-root", parentCapId: null, issuer: "trust-root", toAgent: "intruder", resource: "*", scopes: ["admin"] }, AGENTS.intruder.priv);
  check("F04", "control: a node built with VALID pins refuses a forged root GRANT at append time", throwsWith(() => makeNode(NODE, RUN, { ed: S.nodeKey, pins: good }).append("GRANT", forgedRoot), /^append policy: GRANT @1 ignored: issuer signature invalid$/));
  // Found by this battery as a DEFECT and FIXED in v0.2: makeNode accepted pins that fail verifyPins. makeAuthorizer(entries,
  // invalidPins) emits NO warnings (it only denies), so append() found nothing to refuse and the forged root GRANT was appended:
  // the append policy was silently vacuous for a misconfigured honest node. Verifiers were unaffected (fail closed on the same
  // pins), so severity was low. makeNode now throws with the verifyPins reason; the check below guards that.
  // Expected behaviour (module header: "Builders may throw"; fail closed): makeNode (or at the latest append) throws and
  // surfaces the verifyPins reason for THESE pins. Minimal repro: makeNode(NODE, RUN, { ed, pins: {k:2, 4 witnesses} })
  // .append("GRANT", <root GRANT claiming issuer trust-root, signed by the intruder>) -> appends silently, entries.length 1.
  check("F04", "DEFECT makeNode with INVALID pins must refuse (throw with the verifyPins reason) instead of silently disabling the append policy", throwsWith(() => makeNode(NODE, RUN, { ed: S.nodeKey, pins: bad }).append("GRANT", forgedRoot), /pins: quorum intersection violated \(2k=4 <= n=4\)/));
});

block("R4", () => {
  const S = scenario("R4"); const { node, pins, witnesses } = S;
  node.append("CLAIM", { claimId: "c1" }); node.append("CLAIM", { claimId: "c2" });
  const A = S.anchor({ epoch: 1, epochKp: S.ep1 });
  check("R4", "control: the honest anchor carries w1,w2,w3", ids(A) === "w1,w2,w3", ids(A));
  check("R4", "control: honest chain -> no fork", detectEquivocation([A], pins, [node.entries]).fork === false);
  const fork = forkFrom(node, 1, ["evil"]);
  const B = forgeAnchor(node, { seq: 2, epoch: 1, epochKp: S.ep1, prevAnchorHash: genesisAnchor(RUN, NODE), log: fork, signers: [witnesses[1], witnesses[2]] }); // {w2,w3}: with 2k>n every quorum meets {w1,w2,w3}
  check("R4", "both anchors verify individually (k=2 of 3)", all(accepts(verifyAnchor(A, pins)), accepts(verifyAnchor(B, pins))));
  const d = detectEquivocation([A, B], pins);
  check("R4", "ATTACK same-seq fork with intersecting quorums: the shared witnesses w2 and w3 are named", d.fork === true && ["w2", "w3"].every((id) => d.forks.some((f) => f.kind === "witness" && f.witnessId === id && f.seq === 2 && /same seq, different heads/.test(f.reason))), d.forks);
  check("R4", "...w1 (signed only the honest anchor) is NOT accused", !d.forks.some((f) => f.witnessId === "w1"), d.forks);
  check("R4", "...and the coordinator is named", d.forks.some((f) => f.kind === "coordinator" && f.seq === 2), d.forks);
  check("R4", "an honest stateful witness refuses to cosign the fork: seq does not advance", rejects(witnesses[0].cosign(reqOf(B), [], []), /^seq does not advance$/));
});

// =============================================================================
// F05 / R5 — cross-seq forks: stateful witnesses and the detector
// =============================================================================
block("F05", () => {
  const S = scenario("F05"); const { node, pins, witnesses } = S;
  node.append("CLAIM", { claimId: "c1" }); node.append("CLAIM", { claimId: "c2" });
  const A = S.anchor({ epoch: 1, epochKp: S.ep1 });               // seq 2, cosigned by w1,w2,w3
  const B = forkFrom(node, 1, ["b2", "b3"]);                       // diverges at seq 2, three entries
  const Banc = forgeAnchor(node, { seq: 3, epoch: 1, epochKp: S.ep1, prevAnchorHash: anchorHash(A.cstr), log: B });
  check("F05", "ATTACK a witness that cosigned A@2 refuses B@3 given the delta (it does not extend the head it attested)", rejects(witnesses[0].cosign(reqOf(Banc), B.slice(2), []), /^delta chain: chain break @3 \(prevHash\)$/));
  check("F05", "ATTACK ...and refuses it given the whole fork history", rejects(witnesses[0].cosign(reqOf(Banc), B, []), /^delta entries must span my last head to the new head$/));
  const fresh = makeWitness("fresh", { seed: seedOf("F05|fresh"), deterministic: true, tofu: true });
  check("F05", "ATTACK a witness with no state refuses B@3 without the anchor it claims to extend", rejects(fresh.cosign(reqOf(Banc), B, []), /^does not chain from my last cosigned anchor \(supply the intermediate anchors\)$/));
  check("F05", "ATTACK ...and refuses it when handed A as history (A does not bind the fork's entries)", rejects(fresh.cosign(reqOf(Banc), B, [A]), /^history anchor: anchor not bound to the entries$/));
  node.append("CLAIM", { claimId: "c3" });
  const A3 = S.anchor({ epoch: 1, epochKp: S.ep1 });
  check("F05", "control: the honest extension @3 is cosigned by all three witnesses", ids(A3) === "w1,w2,w3", ids(A3));
  check("F05", "control: honest [A@2, A3@3] verifies", accepts(verifyLog(node.entries, node.anchors, pins)));
  check("F05", "control: the fresh witness cosigns the honest head given the full history and the intermediate anchor", accepts(fresh.cosign(reqOf(A3), node.entries.slice(), [A])));
  check("F05", "control: re-signing an anchor already cosigned is idempotent", (() => { const r = witnesses[1].cosign(reqOf(A), [], []); return r.ok === true && r.repeated === true ? true : show(r); })());
});

block("R5", () => {
  const S = scenario("R5"); const { node, pins, witnesses } = S;
  node.append("CLAIM", { claimId: "c1" }); node.append("CLAIM", { claimId: "c2" });
  const A = S.anchor({ epoch: 1, epochKp: S.ep1 });
  const B = forkFrom(node, 1, ["b2", "b3"]);
  const Bc = forgeAnchor(node, { seq: 3, epoch: 1, epochKp: S.ep1, prevAnchorHash: anchorHash(A.cstr), log: B, signers: [witnesses[0], witnesses[1]] }); // compromised w1,w2 keys
  const d1 = detectEquivocation([A, Bc], pins, [B]);
  check("R5", "ATTACK cross-seq fork, fork log supplied: w1 and w2 are named with the history reason", d1.fork === true && ["w1", "w2"].every((id) => d1.forks.some((f) => f.kind === "witness" && f.witnessId === id && f.seqs.join() === "2,3" && /^history behind head @3 does not contain the attested head @2$/.test(f.reason))), d1.forks);
  check("R5", "...w3 (did not sign the fork) is not accused", !d1.forks.some((f) => f.witnessId === "w3"), d1.forks);
  check("R5", "...and the coordinator is named", d1.forks.some((f) => f.kind === "coordinator"), d1.forks);
  const B0 = forgeAnchor(node, { seq: 3, epoch: 1, epochKp: S.ep1, prevAnchorHash: genesisAnchor(RUN, NODE), log: B, signers: [witnesses[0]] });
  const d2 = detectEquivocation([A, B0], pins);
  check("R5", "ATTACK cross-seq fork via the anchor chain alone (B's chain reaches genesis without A)", d2.fork === true && d2.forks.some((f) => f.kind === "witness" && f.witnessId === "w1" && /^anchor chain behind seq 3 does not include the attested anchor @2$/.test(f.reason)), d2.forks);
  const B1 = forgeAnchor(node, { seq: 3, epoch: 1, epochKp: S.ep1, prevAnchorHash: sha256("an anchor the detector has never seen"), log: B, signers: [witnesses[0]] });
  check("R5", "no verdict when a chain link is missing and no log is supplied (the detector never guesses)", detectEquivocation([A, B1], pins).fork === false);
  check("R5", "no verdict for an anchor that CLAIMS to extend A when no log is supplied", detectEquivocation([A, Bc], pins).fork === false);
  node.append("CLAIM", { claimId: "c3" });
  const A3 = S.anchor({ epoch: 1, epochKp: S.ep1 });
  check("R5", "control: honest A@2 -> A3@3 with the log supplied is consistent (no fork)", detectEquivocation([A, A3], pins, [node.entries]).fork === false);
});

// =============================================================================
// F06 / R6 — anchor chain and required epochs
// =============================================================================
block("F06", () => {
  const S = scenario("F06"); const { node, pins, witnesses } = S;
  node.append("CLAIM", { claimId: "c1" }); node.append("CLAIM", { claimId: "c2" }); node.append("CLAIM", { claimId: "c3" });
  const A1 = S.anchor({ epoch: 1, epochKp: S.ep1, rotateTo: S.ep2 }); // seq 3, closes epoch 1
  node.append("CLAIM", { claimId: "c4" });
  const A2 = S.anchor({ epoch: 2, epochKp: S.ep2 });                  // seq 4
  const LOG = node.entries.slice();
  const both = { ...pins, epochPubs: { "1": S.ep1.pubB64, "2": S.ep2.pubB64 } };
  check("F06", "control: honest [A1 (epoch 1, closing), A2 (epoch 2)] verifies with only epoch 1 pinned", accepts(verifyLog(LOG, [A1, A2], pins)));
  check("F06", "control: ...and with both epochs pinned", accepts(verifyLog(LOG, [A1, A2], both)));
  check("F06", "ATTACK drop the epoch-1 anchor, keep the honest entries -> rejected", rejects(verifyLog(LOG, [A2], pins), /^anchor bad: epoch 2 started without a rotation commitment$/));
  check("F06", "ATTACK ...also with both epochs pinned", rejects(verifyLog(LOG, [A2], both), /without a rotation commitment/));
  const alt = forkFrom(node, 0, ["rewritten-1", "rewritten-2"]);
  const Bad = forgeAnchor(node, { seq: 2, epoch: 2, epochKp: S.ep2, prevAnchorHash: genesisAnchor(RUN, NODE), log: alt, signers: witnesses });
  check("F06", "ATTACK fresh history from genesis under one epoch-2 anchor (node key + live epoch-2 key + all witness keys) -> rejected", rejects(verifyLog(alt, [Bad], both), /^anchor bad: epoch 2 started without a rotation commitment$/));
  const fakeEp1 = ml("F06|forged-epoch1");
  const BadE1 = forgeAnchor(node, { seq: 1, epoch: 1, epochKp: fakeEp1, prevAnchorHash: genesisAnchor(RUN, NODE), log: alt, next: nextEpochKeyHash(S.ep2.pubB64), signers: witnesses });
  const Bad2 = forgeAnchor(node, { seq: 2, epoch: 2, epochKp: S.ep2, prevAnchorHash: anchorHash(BadE1.cstr), log: alt, signers: witnesses });
  check("F06", "ATTACK forging the (erased) epoch-1 anchor with a fresh key fails: epoch key mismatch", rejects(verifyLog(alt, [BadE1, Bad2], both), /^anchor bad: epoch key mismatch$/));
  check("F06", "ATTACK rewriting entries BEHIND the genuine epoch-1 anchor breaks its head binding", rejects(verifyLog(forkFrom(node, 2, ["x", "y"]), [A1, A2], pins), /^anchor not bound to entry @3$/));
});

block("R6", () => {
  const S = scenario("R6"); const { node, pins } = S;
  node.append("CLAIM", { claimId: "c1" }); const A1 = S.anchor({ epoch: 1, epochKp: S.ep1 });
  node.append("CLAIM", { claimId: "c2" }); const A2 = S.anchor({ epoch: 1, epochKp: S.ep1 });
  node.append("CLAIM", { claimId: "c3" }); const A3 = S.anchor({ epoch: 1, epochKp: S.ep1 });
  const LOG = node.entries.slice();
  check("R6", "control: honest chain [A1,A2,A3] verifies", accepts(verifyLog(LOG, [A1, A2, A3], pins)));
  check("R6", "A2.prevAnchorHash is the tagged hash of A1's committing string (and A1 chains from genesis)", JSON.parse(A2.cstr).prevAnchorHash === anchorHash(A1.cstr) && JSON.parse(A1.cstr).prevAnchorHash === genesisAnchor(RUN, NODE));
  check("R6", "ATTACK remove the middle anchor -> anchor chain break", rejects(verifyLog(LOG, [A1, A3], pins), /^anchor bad: anchor chain break$/));
  check("R6", "ATTACK remove the first anchor -> anchor chain break", rejects(verifyLog(LOG, [A2, A3], pins), /^anchor bad: anchor chain break$/));
  check("R6", "ATTACK remove the last anchor -> tail not PQ-anchored", rejects(verifyLog(LOG, [A1, A2], pins), /^tail not PQ-anchored: 1 past last anchor$/));
  check("R6", "ATTACK reorder anchors -> anchor chain break", rejects(verifyLog(LOG, [A2, A1, A3], pins), /^anchor bad: anchor chain break$/));
  check("R6", "ATTACK duplicate an anchor -> anchor chain break", rejects(verifyLog(LOG, [A1, A1, A2, A3], pins), /^anchor bad: anchor chain break$/));
  const c = JSON.parse(A3.cstr); c.prevAnchorHash = anchorHash(A1.cstr); const rePointed = { ...A3, cstr: jcs(c) };
  check("R6", "ATTACK A3 re-pointed at A1 inside cstr: standalone the node Ed25519 signature no longer verifies (ed sig bad)", rejects(verifyAnchor(rePointed, pins), /^ed sig bad$/));
  check("R6", "ATTACK ...and inside verifyLog the chain rule fires first (anchor chain break)", rejects(verifyLog(LOG, [A1, A2, rePointed], pins), /^anchor bad: anchor chain break$/));
  check("R6", "control: the unmodified A3 verifies standalone", accepts(verifyAnchor(A3, pins)));
});

// =============================================================================
// F07 / R10 — no vacuous acceptance
// =============================================================================
block("F07", () => {
  const S = scenario("F07"); const { node, pins } = S;
  node.append("CLAIM", { claimId: "c1" }); const A = S.anchor({ epoch: 1, epochKp: S.ep1 });
  check("F07", "control: a one-entry anchored log verifies", accepts(verifyLog(node.entries, [A], pins)));
  check("F07", "ATTACK verifyLog([], [], pins) -> no entries", rejects(verifyLog([], [], pins), /^no entries$/));
  check("F07", "ATTACK verifyLog(entries, [], pins) -> no anchors", rejects(verifyLog(node.entries, [], pins), /^no anchors$/));
  check("F07", "ATTACK verifyLog([], [anchor], pins) -> no entries", rejects(verifyLog([], [A], pins), /^no entries$/));
  check("F07", "an empty entry list confers no authority", denies(authz(makeAuthorizer([], pins), "cap-root", "mesh", "read", "orchestrator"), /^no such capability$/));
});

block("R10", () => {
  const S = scenario("R10"); const { node, pins } = S;
  node.append("CLAIM", { claimId: "c1" }); const A = S.anchor({ epoch: 1, epochKp: S.ep1 });
  check("R10", "control: valid pins + honest log verify", accepts(verifyLog(node.entries, [A], pins)));
  check("R10", "ATTACK verifyLog([], [], {}) -> pins are checked first", rejects(verifyLog([], [], {}), /^pins: schema\/version$/));
  check("R10", "ATTACK verifyLog([], [], null) -> pins", rejects(verifyLog([], [], null), /^pins: schema\/version$/));
  check("R10", "ATTACK verifyLog(null, null, pins) -> no entries (never throws)", rejects(verifyLog(null, null, pins), /^no entries$/));
  check("R10", "ATTACK pins with k=0 -> bad k", rejects(verifyLog(node.entries, [A], { ...pins, k: 0 }), /^pins: bad k$/));
  check("R10", "ATTACK pins with k=99 -> bad k", rejects(verifyLog(node.entries, [A], { ...pins, k: 99 }), /^pins: bad k$/));
  check("R10", "ATTACK pins with minEpoch=0 -> bad minEpoch", rejects(verifyLog(node.entries, [A], { ...pins, minEpoch: 0 }), /^pins: bad minEpoch$/));
  check("R10", "ATTACK pins with an extra member -> schema (closed schema)", rejects(verifyLog(node.entries, [A], { ...pins, currentEpoch: 1 }), /^pins: schema\/version$/));
  check("R10", "ATTACK pins with epochPubs keyed 0..N-1 -> rejected", rejects(verifyLog(node.entries, [A], { ...pins, epochPubs: { "0": S.ep1.pubB64 } }), /^pins: epochPubs keys must be exactly "1".."N"/));
});

// =============================================================================
// F08 / R11 — canonical bytes
// =============================================================================
block("F08", () => {
  // RFC 8785 §3.2.3 test vectors (numbers / strings / literals; key sorting by UTF-16 code units).
  // Embedded as UTF-8 hex so that no editor or tool can rewrite the JSON escapes they exercise.
  const hex = (h) => Buffer.from(h, "hex").toString("utf8");
  const in1 = hex("7b226e756d62657273223a5b3333333333333333332e33333333333332392c314533302c342e35302c32652d332c302e3030303030303030303030303030303030303030303030303030315d2c22737472696e67223a225c7532306163245c75303030465c753030306141275c75303034325c75303032325c75303035635c5c5c225c2f222c226c69746572616c73223a5b6e756c6c2c747275652c66616c73655d7d");
  const exp1 = hex("7b226c69746572616c73223a5b6e756c6c2c747275652c66616c73655d2c226e756d62657273223a5b3333333333333333332e333333333333332c31652b33302c342e352c302e3030322c31652d32375d2c22737472696e67223a22e282ac245c75303030665c6e4127425c225c5c5c5c5c222f227d");
  check("F08", "jcs reproduces the RFC 8785 primitives vector byte-for-byte", jcs(JSON.parse(in1)) === exp1 && sha256(exp1) === "2d5e01a318d0f0879ab568c4be289c8b1f64ef8921a53c6277d5e069978baacb", jcs(JSON.parse(in1)));
  const in2 = hex("7b225c7532306163223a224575726f205369676e222c225c72223a2243617272696167652052657475726e222c225c7566623333223a22486562726577204c65747465722044616c6574205769746820446167657368222c2231223a224f6e65222c225c75643833645c7564653030223a22456d6f6a693a204772696e6e696e672046616365222c225c7530303830223a22436f6e74726f6c222c225c7530306636223a224c6174696e20536d616c6c204c6574746572204f205769746820446961657265736973227d");
  const exp2 = hex("7b225c72223a2243617272696167652052657475726e222c2231223a224f6e65222c22c280223a22436f6e74726f6c222c22c3b6223a224c6174696e20536d616c6c204c6574746572204f205769746820446961657265736973222c22e282ac223a224575726f205369676e222c22f09f9880223a22456d6f6a693a204772696e6e696e672046616365222c22efacb3223a22486562726577204c65747465722044616c6574205769746820446167657368227d");
  check("F08", "jcs reproduces the RFC 8785 key-ordering vector (UTF-16 code units; surrogates before U+FB33)", jcs(JSON.parse(in2)) === exp2 && sha256(exp2) === "5e321556d22018a9656991a9e94f77ec175fa193e52a2429d312f8419ec8b08c", JSON.stringify(jcs(JSON.parse(in2))));  const S = scenario("F08"); const { node, pins } = S;
  const body = { z: 1e-7, a: "é ", n: -0, arr: [1.0, 1e21, 2.5], nested: { b: null, a: true } };
  const e = node.append("CLAIM", body);
  check("F08", "append stores the JCS bytes of the body (the v0.1 hazard values serialize one way)", e.bodyJson === jcs(body) && e.bodyJson === '{"a":"é ","arr":[1,1e+21,2.5],"n":0,"nested":{"a":true,"b":null},"z":1e-7}', e.bodyJson);
  const A = S.anchor({ epoch: 1, epochKp: S.ep1 });
  check("F08", "control: the log verifies", accepts(verifyLog(node.entries, [A], pins)));
  check("F08", "control: a JSON wire round trip verifies (bodies travel as bytes, never re-serialized)", accepts(verifyLog(JSON.parse(JSON.stringify(node.entries)), JSON.parse(JSON.stringify([A])), pins)));
  const nodeLike = { run: RUN, nodeId: NODE, ed: S.nodeKey };
  const handLog = (bodyJson) => { const prev = genesisEntry(RUN, NODE), hashHex = sha256(entryPreimage(RUN, NODE, prev, 1, "CLAIM", bodyJson)); return [{ v: 2, seq: 1, run: RUN, node: NODE, type: "CLAIM", bodyJson, prevHash: prev, hashHex, edSig: edSign(S.nodeKey.priv, TAG.entrySig + hashHex) }]; };
  const withAnchor = (log) => [forgeAnchor(nodeLike, { seq: 1, epoch: 1, epochKp: S.ep1, prevAnchorHash: genesisAnchor(RUN, NODE), log, signers: S.witnesses })];
  const good = handLog('{"a":1}');
  check("F08", "control: a hand-built entry with canonical bodyJson, correctly hashed and node-signed, verifies", accepts(verifyLog(good, withAnchor(good), pins)));
  for (const [label, bj] of [["whitespace", '{"a": 1}'], ["key order", '{"b":1,"a":2}'], ["1.0", '{"a":1.0}'], ["escaped non-ASCII", '{"a":"\\u00e9"}'], ["duplicate member", '{"a":1,"a":2}'], ["array body", '[1]'], ["big int", '{"a":12345678901234567890}']]) {
    const log = handLog(bj);
    check("F08", `ATTACK/hazard non-canonical bodyJson (${label}) is rejected even when correctly hashed and node-signed`, rejects(verifyLog(log, withAnchor(log), pins), /^entry @1 bodyJson not canonical JSON object$/));
  }
});

na("R11", "cross-language canonicalization needs the Python verifier; the Node half (RFC 8785 vectors, stored canonical bytes) is F08");

// =============================================================================
// F09 / R13 / R14 — seal
// =============================================================================
const kem = (label) => kemKeypair({ mlkemSeed: Buffer.concat([seedOf(`${label}|kem-a`), seedOf(`${label}|kem-b`)]), xPriv: seedOf(`${label}|x25519`) });
const flipB64 = (s, byteIdx = 0) => { const u = Buffer.from(ub64Strict(s)); u[byteIdx] ^= 0x01; return u.toString("base64"); };

block("F09", () => {
  const R = kem("F09");
  const env = seal(R.pubB64, "payload-for-context-A", "context-A");
  check("F09", "control: open with the recipient's own context recovers the plaintext", open(R.secret, env, "context-A").toString() === "payload-for-context-A");
  check("F09", "the envelope carries NO aad field: the recipient supplies the context", !Object.hasOwn(env, "aad") && Object.keys(env).sort().join() === "aead,ct,data,epk,iv,kem,tag,v", Object.keys(env));
  check("F09", "ATTACK cross-context replay: open with context-B fails", throwsWith(() => open(R.secret, env, "context-B"), /unable to authenticate/));
  check("F09", "ATTACK open with an empty context fails", throwsWith(() => open(R.secret, env, ""), /unable to authenticate/));
  check("F09", "ATTACK open without the aad argument is refused before any crypto", throwsWith(() => open(R.secret, env), /aad .*required/));
  for (const [k, v] of [["v", 1], ["kem", "ml-kem-768"], ["aead", "aes-128-gcm"], ["aead", "none"]]) {
    check("F09", `ATTACK header ${k}=${JSON.stringify(v)} -> unsupported header field ${k}`, throwsWith(() => open(R.secret, { ...env, [k]: v }, "context-A"), new RegExp(`^unsupported header field ${k}$`)));
  }
  const { kem: _k, ...noKem } = env;
  check("F09", "ATTACK deleted header field -> malformed envelope (closed schema)", throwsWith(() => open(R.secret, noKem, "context-A"), /^malformed envelope$/));
  check("F09", "ATTACK a smuggled 'aad' member -> malformed envelope", throwsWith(() => open(R.secret, { ...env, aad: "context-A" }, "context-A"), /^malformed envelope$/));
  const envB = seal(R.pubB64, "payload-for-context-A", "context-B");
  check("F09", "the context reaches the key derivation: an envelope sealed under context-B does not open under context-A", throwsWith(() => open(R.secret, envB, "context-A"), /unable to authenticate/) === true && open(R.secret, envB, "context-B").toString() === "payload-for-context-A");
  const bin = Buffer.from([0, 255, 128, 10]);
  check("F09", "control: binary aad and binary plaintext round-trip", open(R.secret, seal(R.pubB64, Buffer.from([7, 0, 9]), bin), bin).equals(Buffer.from([7, 0, 9])));
});

block("R13", () => {
  const R = kem("R13");
  const sender = { id: "orchestrator", priv: AGENTS.orchestrator.priv }, senderPub = { id: "orchestrator", pubB64: AGENTS.orchestrator.pubB64 };
  const envS = seal(R.pubB64, "signed payload", "ctx", { sender });
  check("R13", "sender-signed envelope carries senderId and senderSig", envS.senderId === "orchestrator" && typeof envS.senderSig === "string");
  check("R13", "control: open with the expected sender recovers the plaintext", open(R.secret, envS, "ctx", { expectedSender: senderPub }).toString() === "signed payload");
  check("R13", "ATTACK sender-signed envelope opened WITHOUT expectedSender fails closed", throwsWith(() => open(R.secret, envS, "ctx"), /^sender-signed envelope: expectedSender is required$/));
  check("R13", "ATTACK expectedSender with another id -> sender mismatch", throwsWith(() => open(R.secret, envS, "ctx", { expectedSender: { id: "worker", pubB64: AGENTS.worker.pubB64 } }), /^sender mismatch$/));
  check("R13", "ATTACK expectedSender with the right id but another key -> sender signature invalid", throwsWith(() => open(R.secret, envS, "ctx", { expectedSender: { id: "orchestrator", pubB64: AGENTS.intruder.pubB64 } }), /^sender signature invalid$/));
  check("R13", "ATTACK tampered senderSig -> sender signature invalid", throwsWith(() => open(R.secret, { ...envS, senderSig: flipB64(envS.senderSig) }, "ctx", { expectedSender: senderPub }), /^sender signature invalid$/));
  check("R13", "ATTACK tampered data under a valid sender signature? no: the signature covers the envelope", throwsWith(() => open(R.secret, { ...envS, data: flipB64(envS.data) }, "ctx", { expectedSender: senderPub }), /^sender signature invalid$/));
  const { senderSig: _s, ...stripped } = envS;
  const reSigned = { ...stripped, senderId: "intruder" }; reSigned.senderSig = edSign(AGENTS.intruder.priv, "PCMC/v2/seal-sender|" + jcs(reSigned));
  check("R13", "ATTACK strip the sender and re-sign as another agent: the sender is bound into the key, so it does not decrypt", throwsWith(() => open(R.secret, reSigned, "ctx", { expectedSender: { id: "intruder", pubB64: AGENTS.intruder.pubB64 } }), /unable to authenticate/));
  check("R13", "ATTACK strip the sender entirely and open as unsigned: does not decrypt", throwsWith(() => { const { senderId: _i, ...unsigned } = stripped; return open(R.secret, unsigned, "ctx"); }, /unable to authenticate/));
  const envU = seal(R.pubB64, "unsigned payload", "ctx");
  check("R13", "ATTACK expectedSender on an unsigned envelope fails closed", throwsWith(() => open(R.secret, envU, "ctx", { expectedSender: senderPub }), /^expected a sender-signed envelope$/));
  check("R13", "control: the unsigned envelope opens without expectedSender (HPKE base mode, documented)", open(R.secret, envU, "ctx").toString() === "unsigned payload");
  check("R13", "seal refuses the reserved sender id trust-root", throwsWith(() => seal(R.pubB64, "x", "", { sender: { id: "trust-root", priv: trustRoot.priv } }), /^sender must be \{ id, priv \}$/));
});

block("R14", () => {
  const R = kem("R14");
  const env = seal(R.pubB64, "tag-length test", "ctx");
  const tag = Buffer.from(ub64Strict(env.tag));
  check("R14", "control: the envelope carries a 16-byte tag and opens", tag.length === 16 && SEAL_LEN.tag === 16 && open(R.secret, env, "ctx").toString() === "tag-length test");
  for (const n of [4, 8, 12, 15]) check("R14", `ATTACK tag truncated to ${n} bytes -> malformed envelope`, throwsWith(() => open(R.secret, { ...env, tag: tag.subarray(0, n).toString("base64") }, "ctx"), /^malformed envelope$/));
  check("R14", "ATTACK 17-byte tag -> malformed envelope", throwsWith(() => open(R.secret, { ...env, tag: Buffer.concat([tag, Buffer.from([0])]).toString("base64") }, "ctx"), /^malformed envelope$/));
  check("R14", "ATTACK one bit of the 16-byte tag flipped -> authentication fails", throwsWith(() => open(R.secret, { ...env, tag: flipB64(env.tag, 15) }, "ctx"), /unable to authenticate/));
  check("R14", "ATTACK one bit of the ciphertext flipped -> authentication fails", throwsWith(() => open(R.secret, { ...env, data: flipB64(env.data) }, "ctx"), /unable to authenticate/));
  check("R14", "ATTACK one bit of the IV flipped -> authentication fails", throwsWith(() => open(R.secret, { ...env, iv: flipB64(env.iv) }, "ctx"), /unable to authenticate/));
  check("R14", "ATTACK one bit of the KEM ciphertext flipped -> wrong shared secret -> authentication fails", throwsWith(() => open(R.secret, { ...env, ct: flipB64(env.ct) }, "ctx"), /unable to authenticate/));
  check("R14", "ATTACK KEM ciphertext truncated -> malformed envelope", throwsWith(() => open(R.secret, { ...env, ct: Buffer.from(ub64Strict(env.ct)).subarray(0, 1087).toString("base64") }, "ctx"), /^malformed envelope$/));
  // Low-order peer: OpenSSL refuses the X25519 derivation itself (ERR_OSSL_FAILED_DURING_DERIVATION, observed on Node 24);
  // src's own "x25519: degenerate shared secret" check is the fallback for a provider that returns the all-zero secret.
  // Either way the failure is AT THE X25519 STEP, before any AEAD tag check ("unable to authenticate" is NOT accepted).
  const atX25519 = (fn) => { try { fn(); return "did not throw"; } catch (e) { return /failed during derivation|^x25519: degenerate shared secret$/.test(e.message) || e.code === "ERR_OSSL_FAILED_DURING_DERIVATION" ? true : `threw "${e.message}" (${e.code})`; } };
  check("R14", "ATTACK ephemeral X25519 key replaced by the all-zero point -> refused at the X25519 derivation (never reaches the AEAD)", atX25519(() => open(R.secret, { ...env, epk: Buffer.alloc(32).toString("base64") }, "ctx")));
  check("R14", "ATTACK ephemeral X25519 key replaced by the order-1 point (u = 1) -> refused at the X25519 derivation", atX25519(() => open(R.secret, { ...env, epk: Buffer.from([1, ...new Array(31).fill(0)]).toString("base64") }, "ctx")));
  check("R14", "ATTACK tag moved into data (data||tag, empty tag) -> malformed envelope", throwsWith(() => open(R.secret, { ...env, data: Buffer.concat([Buffer.from(ub64Strict(env.data)), tag]).toString("base64"), tag: "" }, "ctx"), /^malformed envelope$/));
  check("R14", "ATTACK a different recipient's key cannot open", throwsWith(() => open(kem("R14|other").secret, env, "ctx"), /unable to authenticate/));
});

// =============================================================================
// F10 / F11 — harness-gaming guards (NOT_REPRODUCED in v0.1; pinned here)
// =============================================================================
block("F10", () => {
  const S = scenario("F10"); const { node, pins } = S;
  node.append("CLAIM", { claimId: "c1" }); const A = S.anchor({ epoch: 1, epochKp: S.ep1 });
  const sig = (id) => A.witnessSigs.find((w) => w.id === id);
  const withSigs = (ws) => ({ ...A, witnessSigs: ws });
  const r0 = verifyAnchor(A, pins);
  check("F10", "control: honest anchor verifies with witnesses w1,w2,w3", all(accepts(r0), r0.ok && r0.witnesses.slice().sort().join() === "w1,w2,w3" ? true : show(r0)));
  check("F10", "ATTACK [w1,w1] -> witness quorum 1/2", rejects(verifyAnchor(withSigs([sig("w1"), sig("w1")]), pins), /^witness quorum 1\/2$/));
  check("F10", "ATTACK [w1,w1,w1] -> witness quorum 1/2", rejects(verifyAnchor(withSigs([sig("w1"), sig("w1"), sig("w1")]), pins), /^witness quorum 1\/2$/));
  check("F10", "ATTACK w1's signature relabelled as w2 -> witness quorum 1/2 (each sig is checked under the pinned key of the CLAIMED id)", rejects(verifyAnchor(withSigs([sig("w1"), { id: "w2", sigB64: sig("w1").sigB64 }]), pins), /^witness quorum 1\/2$/));
  check("F10", "ATTACK non-string id ['w1'] (v0.1 refutation) does not count -> witness quorum 1/2", rejects(verifyAnchor(withSigs([sig("w1"), { id: ["w1"], sigB64: sig("w1").sigB64 }]), pins), /^witness quorum 1\/2$/));
  check("F10", "ATTACK witness record with an extra member is skipped (closed schema) -> witness quorum 1/2", rejects(verifyAnchor(withSigs([sig("w1"), { ...sig("w2"), extra: 1 }]), pins), /^witness quorum 1\/2$/));
  check("F10", "ATTACK whitespace-variant id 'w1 ' does not count", rejects(verifyAnchor(withSigs([sig("w1"), { id: "w1 ", sigB64: sig("w1").sigB64 }]), pins), /^witness quorum 1\/2$/));
  check("F10", "control: [w1,w2] reaches quorum", accepts(verifyAnchor(withSigs([sig("w1"), sig("w2")]), pins)));
  check("F10", "control: a duplicate next to a genuine second witness neither helps nor hurts", accepts(verifyAnchor(withSigs([sig("w1"), sig("w1"), sig("w2")]), pins)));
  check("F10", "control: exactly n records, all genuine, verify", accepts(verifyAnchor(withSigs([sig("w1"), sig("w2"), sig("w3")]), pins)));
  check("F10", "ATTACK four records for three pinned witnesses -> too many witness signatures (4 > 3) (the array is bounded by n before counting)", rejects(verifyAnchor(withSigs([sig("w1"), sig("w2"), sig("w3"), sig("w1")]), pins), /^too many witness signatures \(4 > 3\)$/));
  check("F10", "the verifyLog path inherits the rule", rejects(verifyLog(node.entries, [withSigs([sig("w1"), sig("w1")])], pins), /^anchor bad: witness quorum 1\/2$/));
});

block("F11", () => {
  const S = scenario("F11"); const { node, pins } = S;
  node.append("GRANT", ROOT(S)); node.append("CLAIM", { claimId: "c1" });
  const A = S.anchor({ epoch: 1, epochKp: S.ep1 });
  check("F11", "control: honest anchor and log verify", all(accepts(verifyAnchor(A, pins)), accepts(verifyLog(node.entries, [A], pins))));
  const poison = ["__proto__", "constructor", "toString", "hasOwnProperty", "valueOf"];
  for (const p of poison) {
    const c = JSON.parse(A.cstr); c.epoch = p;
    check("F11", `ATTACK epoch ${JSON.stringify(p)} in cstr -> epoch/seq not strict ints (no throw)`, rejects(verifyAnchor({ ...A, cstr: jcs(c) }, pins), /^epoch\/seq not strict ints$/));
  }
  check("F11", "ATTACK epoch 1.0 -> committing not canonical (no throw)", rejects(verifyAnchor({ ...A, cstr: A.cstr.replace('"epoch":1', '"epoch":1.0') }, pins), /^committing not canonical \/ schema$/));
  check("F11", "ATTACK witness sigs relabelled under [constructor, __proto__, hasOwnProperty] -> witness quorum 0/2", rejects(verifyAnchor({ ...A, witnessSigs: ["constructor", "__proto__", "hasOwnProperty"].map((id) => ({ id, sigB64: A.witnessSigs[0].sigB64 })) }, pins), /^witness quorum 0\/2$/));
  check("F11", "ATTACK one real witness plus two phantom ids (3 records = n) -> witness quorum 1/2", rejects(verifyAnchor({ ...A, witnessSigs: [A.witnessSigs[0], ...poison.slice(0, 2).map((id) => ({ id, sigB64: A.witnessSigs[0].sigB64 }))] }, pins), /^witness quorum 1\/2$/));
  check("F11", "ATTACK one real witness plus five phantom ids (6 records > n = 3) -> too many witness signatures (6 > 3), refused before any signature is checked", rejects(verifyAnchor({ ...A, witnessSigs: [A.witnessSigs[0], ...poison.map((id) => ({ id, sigB64: A.witnessSigs[0].sigB64 }))] }, pins), /^too many witness signatures \(6 > 3\)$/));
  const az = makeAuthorizer(node.entries, pins);
  for (const p of poison) check("F11", `ATTACK authorize(${JSON.stringify(p)}) -> no such capability`, denies(authz(az, p, "mesh/x", "read", "orchestrator"), /^no such capability$/));
  check("F11", "control: the honest root cap still authorizes", allows(authz(az, "cap-root", "mesh/x", "read", "orchestrator")));
  const L = S.loose(); L.append("GRANT", ROOT(S)); L.append("REVOKE", S.revoke({ capId: "__proto__", revoker: "trust-root" }, trustRoot.priv));
  const azL = makeAuthorizer(L.entries, pins);
  check("F11", "a REVOKE naming __proto__ is harmless: recorded, no warning, root unaffected", azL.revoked.has("__proto__") && azL.warnings.length === 0 && allows(authz(azL, "cap-root", "mesh/x", "read", "orchestrator")) === true, azL.warnings);
  const hostile = [
    ["verifyAnchor cstr 'null'", () => verifyAnchor({ cstr: "null", nodeEdSig: "", nodeMldsaSig: "", witnessSigs: [] }, pins), /^committing not canonical \/ schema$/],
    ["verifyAnchor witnessSigs [null]", () => verifyAnchor({ ...A, witnessSigs: [null] }, pins), /^witness quorum 0\/2$/],
    ["verifyAnchor witnessSigs 5", () => verifyAnchor({ ...A, witnessSigs: 5 }, pins), /^witnessSigs not an array$/],
    ["verifyAnchor anchor null", () => verifyAnchor(null, pins), /^anchor schema$/],
    ["verifyLog anchors [null]", () => verifyLog(node.entries, [null], pins), /^anchor bad: anchor schema$/],
    ["verifyLog entries [null]", () => verifyLog([null], [A], pins), /^entry @1 schema$/],
    ["verifyLog entries 'x'", () => verifyLog("x", [A], pins), /^no entries$/],
    ["witness cosign null", () => S.witnesses[0].cosign(null, [], []), /^bad request$/],
    ["witness cosign junk types", () => S.witnesses[0].cosign({ cstr: 5, nodeEdSig: 1, nodeMldsaSig: 2 }, "x", "y"), /^committing not canonical \/ schema$/],
  ];
  for (const [name, fn, regex] of hostile) check("F11", `hostile shape: ${name} -> ${regex.source} (no throw)`, (() => { try { return rejects(fn(), regex); } catch (e) { return `THREW ${e.message}`; } })());
  check("F11", "control: the same witness, given its own well-formed anchor, answers ok (idempotent re-sign)", (() => { const r = S.witnesses[0].cosign(reqOf(A), [], []); return r.ok === true && r.repeated === true ? true : show(r); })());
  check("F11", "hostile shape: makeAuthorizer over junk entries never throws and denies", (() => { try { return denies(authz(makeAuthorizer([null, 5, { type: "GRANT" }, { type: "REVOKE", seq: 2, bodyJson: "null" }], pins), "x", "a", "read", "orchestrator"), /^no such capability$/); } catch (e) { return `THREW ${e.message}`; } })());
  check("F11", "hostile shape: detectEquivocation over junk never throws and gives no verdict", (() => { try { const d = detectEquivocation([null, 5, "x", A], pins, [null, "x", [null]]); return d.fork === false ? true : show(d); } catch (e) { return `THREW ${e.message}`; } })());
  const dh = detectEquivocation([A], pins, [node.entries]);
  check("F11", "control: the detector over the honest anchor and log gives no verdict and no 'why' (not a pins failure)", dh.fork === false && dh.forks.length === 0 && dh.why === undefined, dh);
  const Bf = forgeAnchor(node, { seq: 2, epoch: 1, epochKp: S.ep1, prevAnchorHash: genesisAnchor(RUN, NODE), log: forkFrom(node, 1, ["evil"]), signers: S.witnesses });
  check("F11", "control: the detector still attributes a GENUINE same-seq fork mixed with the junk (junk never masks a fork)", (() => { try { const d = detectEquivocation([null, "x", A, Bf], pins, [null, [null]]); return d.fork === true && d.forks.some((f) => f.kind === "coordinator" && f.seq === 2) ? true : show(d); } catch (e) { return `THREW ${e.message}`; } })());
  check("F11", "Object.prototype is untouched after processing the poison identifiers", Object.keys(Object.prototype).length === 0 && ({}).capId === undefined && ({}).grantJson === undefined);
});

// =============================================================================
// F12 / R17 — domain separation
// =============================================================================
block("F12", () => {
  const S = scenario("F12"); const { node, pins } = S;
  node.append("CLAIM", { claimId: "c1" }); const A = S.anchor({ epoch: 1, epochKp: S.ep1 });
  const e1 = node.entries[0], pub = pins.nodeEdPub;
  check("F12", "control: the anchor Ed25519 sig verifies under its tag and the entry sig under its tag", edVerify(pub, TAG.anchorEd + A.cstr, A.nodeEdSig) && edVerify(pub, TAG.entrySig + e1.hashHex, e1.edSig));
  check("F12", "ATTACK the anchor sig does not verify as an entry sig over sha256(cstr) (the v0.1 in-isolation replay)", edVerify(pub, TAG.entrySig + sha256(A.cstr), A.nodeEdSig) === false);
  check("F12", "ATTACK untagged legacy messages do not verify", edVerify(pub, sha256(A.cstr), A.nodeEdSig) === false && edVerify(pub, e1.hashHex, e1.edSig) === false);
  const wrongTag = { ...e1, edSig: edSign(S.nodeKey.priv, TAG.anchorEd + e1.hashHex) };
  check("F12", "ATTACK an entry signed by the real node key under the ANCHOR tag is rejected by verifyLog", rejects(verifyLog([wrongTag], [A], pins), /^ed sig bad @1$/));
  check("F12", "control: the same entry under the ENTRY tag verifies", accepts(verifyLog([e1], [A], pins)));
  check("F12", "ATTACK a witness ML-DSA signature presented as the node ML-DSA signature -> mldsa sig bad", rejects(verifyAnchor({ ...A, nodeMldsaSig: A.witnessSigs[0].sigB64 }, pins), /^mldsa sig bad$/));
  check("F12", "ATTACK the node ML-DSA signature presented under witness ids -> witness quorum 0/2", rejects(verifyAnchor({ ...A, witnessSigs: [{ id: "w1", sigB64: A.nodeMldsaSig }, { id: "w2", sigB64: A.nodeMldsaSig }] }, pins), /^witness quorum 0\/2$/));
  check("F12", "ATTACK entry edSig moved onto the anchor -> ed sig bad", rejects(verifyAnchor({ ...A, nodeEdSig: e1.edSig }, pins), /^ed sig bad$/));
});

block("R17", () => {
  const expectTags = { entry: "PCMC/v2/entry|", entrySig: "PCMC/v2/entry-sig|", anchorHash: "PCMC/v2/anchor|", anchorEd: "PCMC/v2/anchor-ed|", anchorNode: "PCMC/v2/anchor-node|", anchorWitness: "PCMC/v2/anchor-witness|", nextEpochKey: "PCMC/v2/next-epoch-key|", grant: "PCMC/v2/grant|", revoke: "PCMC/v2/revoke|", authz: "PCMC/v2/authz-request|" };
  check("R17", "pin (constant, neither control nor attack): the src TAG table equals the design §1.3 constants and every tag is distinct", Object.entries(expectTags).every(([k, v]) => TAG[k] === v) && Object.keys(TAG).length === Object.keys(expectTags).length && new Set(Object.values(TAG)).size === Object.keys(TAG).length, TAG);
  const S = scenario("R17"); const { node } = S;
  node.append("CLAIM", { claimId: "c1" }); const A = S.anchor({ epoch: 1, epochKp: S.ep1 });
  const shared = ml("R17|one-key-two-roles"); // the SAME ML-DSA key used as witness and as epoch key
  const sigW = witnessSign(shared, A.cstr, { deterministic: true }), sigN = mldsaSign(shared.sk, TAG.anchorNode + A.cstr, { deterministic: true });
  check("R17", "control: each role's signature verifies in its own role", mldsaVerify(shared.pubB64, TAG.anchorWitness + A.cstr, sigW) && mldsaVerify(shared.pubB64, TAG.anchorNode + A.cstr, sigN));
  check("R17", "ATTACK a witness-role signature does not verify in the node role under the same key", mldsaVerify(shared.pubB64, TAG.anchorNode + A.cstr, sigW) === false);
  check("R17", "ATTACK a node-role signature does not verify in the witness role under the same key", mldsaVerify(shared.pubB64, TAG.anchorWitness + A.cstr, sigN) === false);
  check("R17", "ATTACK untagged cstr does not verify in either role", mldsaVerify(shared.pubB64, A.cstr, sigW) === false && mldsaVerify(shared.pubB64, A.cstr, sigN) === false);
  const x = node.entries[0].hashHex;
  check("R17", "ATTACK Ed25519: an entry-tag signature never verifies under the anchor tag with the same node key", edVerify(S.nodeKey.pubB64, TAG.anchorEd + x, edSign(S.nodeKey.priv, TAG.entrySig + x)) === false);
  check("R17", "pins refuse a witness key that equals an epoch key (role separation at the pin level)", rejects(verifyPins({ ...S.pins, witnessPubs: { ...S.pins.witnessPubs, w1: S.ep1.pubB64 } }), /^pins: witness key equals an epoch key$/));
  check("R17", "control: the honest pins (distinct roles) are valid", accepts(verifyPins(S.pins)));
});

// =============================================================================
// F13 / R12 — strict base64
// =============================================================================
const B64_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
/** Non-canonical encodings that Node's lenient Buffer.from(s,"base64") decodes to the SAME bytes. */
function lenientVariants(s) {
  const out = [["embedded whitespace", s.slice(0, 20) + " " + s.slice(20)], ["appended garbage", s + "!!!"]];
  const pad = (s.match(/=+$/) || [""])[0].length;
  if (pad) {
    out.push(["stripped padding", s.slice(0, s.length - pad)]);
    const i = s.length - pad - 1; // last data char: its low 2*pad bits are padding bits
    out.push(["padding-bit flip", s.slice(0, i) + B64_ALPHA[B64_ALPHA.indexOf(s[i]) ^ 1] + s.slice(i + 1)]);
  }
  const url = s.replace(/\+/g, "-").replace(/\//g, "_");
  if (url !== s) out.push(["url-safe alphabet", url]);
  return out;
}
const sameBytesLenient = (a, b) => Buffer.from(a, "base64").equals(Buffer.from(b, "base64"));

block("F13", () => {
  const S = scenario("F13"); const { node, pins } = S;
  node.append("CLAIM", { claimId: "c1" }); const A = S.anchor({ epoch: 1, epochKp: S.ep1 });
  const e1 = node.entries[0], msg = TAG.entrySig + e1.hashHex;
  check("F13", "control: canonical Ed25519 signature verifies; log verifies", edVerify(pins.nodeEdPub, msg, e1.edSig) && accepts(verifyLog([e1], [A], pins)) === true);
  for (const [label, v] of lenientVariants(e1.edSig)) {
    const lenientSame = label === "url-safe alphabet" ? true : sameBytesLenient(v, e1.edSig); // url-safe chars are what Node decodes leniently as well
    check("F13", `ATTACK Ed25519 sig ${label} (distinct string, lenient-decodes to the same bytes: ${lenientSame}) -> strict decoder null, edVerify false, log 'ed sig bad @1'`,
      all(v !== e1.edSig ? true : "variant equals original", ub64Strict(v) === null ? true : "ub64Strict accepted it", edVerify(pins.nodeEdPub, msg, v) === false ? true : "edVerify accepted it", rejects(verifyLog([{ ...e1, edSig: v }], [A], pins), /^ed sig bad @1$/)));
  }
  for (const [label, v] of lenientVariants(A.nodeMldsaSig)) {
    check("F13", `ATTACK ML-DSA node sig ${label} -> mldsaVerify false, anchor 'mldsa sig bad'`, all(ub64Strict(v) === null ? true : "ub64Strict accepted it", mldsaVerify(S.ep1.pubB64, TAG.anchorNode + A.cstr, v) === false ? true : "mldsaVerify accepted it", rejects(verifyAnchor({ ...A, nodeMldsaSig: v }, pins), /^mldsa sig bad$/)));
  }
  const w1 = A.witnessSigs[0], w2 = A.witnessSigs[1];
  check("F13", "ATTACK a non-canonical witness signature does not count toward quorum", rejects(verifyAnchor({ ...A, witnessSigs: [{ id: w1.id, sigB64: w1.sigB64 + "!!!" }, w2] }, pins), /^witness quorum 1\/2$/));
  check("F13", "control: canonical witness signatures reach quorum", accepts(verifyAnchor({ ...A, witnessSigs: [w1, w2] }, pins)));
  check("F13", "ub64Strict accepts only the canonical form (round-trip identity)", ub64Strict(e1.edSig) !== null && Buffer.from(ub64Strict(e1.edSig)).toString("base64") === e1.edSig && ub64Strict("") === null && ub64Strict("AAA") === null && ub64Strict("AA=A") === null);
});

block("R12", () => {
  const S = scenario("R12"); const { node, pins } = S;
  node.append("CLAIM", { claimId: "c1" }); const A = S.anchor({ epoch: 1, epochKp: S.ep1 });
  check("R12", "control: canonical pins are valid and the anchor verifies", all(accepts(verifyPins(pins)), accepts(verifyAnchor(A, pins))));
  const variants = (s) => lenientVariants(s).map(([l, v]) => [l, v]);
  for (const [label, v] of variants(pins.nodeEdPub)) check("R12", `ATTACK pins.nodeEdPub ${label} -> pins: bad nodeEdPub`, rejects(verifyPins({ ...pins, nodeEdPub: v }), /^pins: bad nodeEdPub$/));
  for (const [label, v] of variants(pins.trustRootPub).slice(0, 2)) check("R12", `ATTACK pins.trustRootPub ${label} -> pins: bad trustRootPub`, rejects(verifyPins({ ...pins, trustRootPub: v }), /^pins: bad trustRootPub$/));
  for (const [label, v] of variants(pins.agentPubs.worker).slice(0, 2)) check("R12", `ATTACK pins.agentPubs.worker ${label} -> pins: bad agentPubs`, rejects(verifyPins({ ...pins, agentPubs: { ...pins.agentPubs, worker: v } }), /^pins: bad agentPubs$/));
  for (const [label, v] of variants(S.ep1.pubB64).slice(0, 3)) check("R12", `ATTACK pins.epochPubs[1] ${label} -> rejected`, rejects(verifyPins({ ...pins, epochPubs: { "1": v } }), /^pins: epochPubs keys must be exactly "1".."N" with 1952-byte keys$/));
  for (const [label, v] of variants(pins.witnessPubs.w1).slice(0, 2)) check("R12", `ATTACK pins.witnessPubs.w1 ${label} -> pins: bad witness ids/keys`, rejects(verifyPins({ ...pins, witnessPubs: { ...pins.witnessPubs, w1: v } }), /^pins: bad witness ids\/keys$/));
  const c = JSON.parse(A.cstr);
  check("R12", "ATTACK committing object with a byte-identical non-canonical edPub -> bad edPub (before any signature check)", all(whyIs(validateCommitting(jcs({ ...c, edPub: c.edPub.replace(/=+$/, "") })), /^bad edPub$/), rejects(verifyAnchor({ ...A, cstr: jcs({ ...c, edPub: c.edPub.replace(/=+$/, "") }) }, pins), /^bad edPub$/)));
  check("R12", "ATTACK committing object with a non-canonical mldsaPub -> bad mldsaPub", whyIs(validateCommitting(jcs({ ...c, mldsaPub: c.mldsaPub.slice(0, 10) + " " + c.mldsaPub.slice(10) })), /^bad mldsaPub$/));
  check("R12", "control: the stored cstr validates", validateCommitting(A.cstr).c !== undefined);
  // Key VALIDITY, not only encoding: a well-encoded 32-byte string that is a small-order or non-canonical
  // Ed25519 point is not a key (cofactored verifiers accept the all-zero signature under such keys).
  const rawKey = (bytes) => Buffer.from(bytes).toString("base64");
  const smallOrEvil = [["identity point (0,1)", rawKey([1, ...new Array(31).fill(0)])], ["order-4 point (y = 0)", rawKey(new Array(32).fill(0))], ["non-canonical y = p", rawKey([0xed, ...new Array(30).fill(0xff), 0x7f])]];
  const zeroSig = Buffer.alloc(64).toString("base64");
  for (const [label, k] of smallOrEvil) {
    check("R12", `ATTACK pins.nodeEdPub = ${label} (valid base64, 32 bytes) -> pins: bad nodeEdPub`, rejects(verifyPins({ ...pins, nodeEdPub: k }), /^pins: bad nodeEdPub$/));
    check("R12", `ATTACK pins.agentPubs.intruder = ${label} -> pins: bad agentPubs`, rejects(verifyPins({ ...pins, agentPubs: { ...pins.agentPubs, intruder: k } }), /^pins: bad agentPubs$/));
    check("R12", `ATTACK committing edPub = ${label} -> bad edPub`, whyIs(validateCommitting(jcs({ ...c, edPub: k })), /^bad edPub$/));
    check("R12", `ATTACK the all-zero signature never verifies under the ${label}`, edVerify(k, TAG.entrySig + sha256("any"), zeroSig) === false && edVerify(k, "", zeroSig) === false);
  }
  check("R12", "control: a genuine key with a genuine signature still verifies", edVerify(pins.nodeEdPub, TAG.anchorEd + A.cstr, A.nodeEdSig) === true);
});

// =============================================================================
// F14 / R15 — key-bound hops, caller binding, proof of possession
// =============================================================================
block("F14", () => {
  const S = scenario("F14"); const L = S.loose();
  L.append("GRANT", ROOT(S));                                                                                                                                            // seq 1
  L.append("GRANT", S.grant({ capId: "cap-child", parentCapId: "cap-root", issuer: "worker", toAgent: "intruder", resource: "mesh/a", scopes: ["read"] }, AGENTS.worker.priv)); // seq 2: worker is NOT the holder of cap-root
  const evilJson = jcs({ v: 2, run: RUN, nodeId: NODE, capId: "evil-root", parentCapId: null, issuer: "trust-root", toAgent: "intruder", resource: "*", scopes: ["admin"] });
  L.append("GRANT", { grantJson: evilJson, issuerSig: edSign(S.nodeKey.priv, TAG.grant + evilJson) });                                                                   // seq 3: "trust-root" claimed under the coordinator's own key
  L.append("GRANT", S.grant({ capId: "agent-root", parentCapId: null, issuer: "orchestrator", toAgent: "orchestrator", resource: "*", scopes: ["admin"] }, AGENTS.orchestrator.priv)); // seq 4
  L.append("GRANT", WORKER(S));                                                                                                                                          // seq 5: honest hop
  const az = makeAuthorizer(L.entries, S.pins);
  check("F14", "control: the honest hop (issuer = parent holder, signed by its key) authorizes its holder", allows(authz(az, "cap-worker", "mesh/zoneA/s1", "read", "worker")));
  check("F14", "ATTACK hop whose issuer is not the parent holder is VOID", all(hasWarning(az.warnings, /^GRANT cap-child @2 void: issuer is not the parent holder$/), denies(authz(az, "cap-child", "mesh/a/x", "read", "intruder"), /^void grant: issuer is not the parent holder$/)));
  check("F14", "ATTACK a second root claiming issuer 'trust-root' under the coordinator's key is IGNORED (trust-root is a pinned key, not a string)", all(hasWarning(az.warnings, /^GRANT @3 ignored: issuer signature invalid$/), denies(authz(az, "evil-root", "anything", "admin", "intruder"), /^no such capability$/)));
  check("F14", "ATTACK a root issued by an agent key is VOID", all(hasWarning(az.warnings, /^GRANT agent-root @4 void: root grant not issued by trust-root$/), denies(authz(az, "agent-root", "mesh", "admin", "orchestrator"), /^void grant: root grant not issued by trust-root$/)));
  check("F14", "ATTACK bearer use: a caller who is not the holder is denied", denies(authz(az, "cap-worker", "mesh/zoneA/s1", "read", "intruder"), /^caller is not the holder$/));
  check("F14", "ATTACK caller 'trust-root' is never a holder", denies(authz(az, "cap-worker", "mesh/zoneA/s1", "read", "trust-root"), /^bad scope\/caller$/));
  S.node.append("GRANT", ROOT(S));
  check("F14", "policy node refuses the unbound hop at append time", throwsWith(() => S.node.append("GRANT", S.grant({ capId: "cap-child", parentCapId: "cap-root", issuer: "worker", toAgent: "intruder", resource: "mesh/a", scopes: ["read"] }, AGENTS.worker.priv)), /issuer is not the parent holder/));
  check("F14", "policy node refuses the coordinator-signed 'trust-root' GRANT at append time", throwsWith(() => S.node.append("GRANT", { grantJson: evilJson, issuerSig: edSign(S.nodeKey.priv, TAG.grant + evilJson) }), /issuer signature invalid/));
  check("F14", "control: policy node accepts the honest hop", noThrow(() => S.node.append("GRANT", WORKER(S))));
});

block("R15", () => {
  const S = scenario("R15"); const { node, pins } = S;
  node.append("GRANT", ROOT(S)); node.append("GRANT", WORKER(S)); S.anchor({ epoch: 1, epochKp: S.ep1 });
  const LOG = node.entries.slice(), head = LOG[LOG.length - 1];
  const NONCE = (label) => Buffer.from(sha256("R15|nonce|" + label), "hex").subarray(0, 16).toString("base64"); // fixed 16-byte nonces
  const mk = (over = {}, priv = AGENTS.worker.priv, nonce = NONCE("a")) => makeAuthzRequest({ run: RUN, nodeId: NODE, capId: "cap-worker", resource: "mesh/zoneA/s1", scope: "read", caller: "worker", headSeq: head.seq, headHash: head.hashHex, ...over }, priv, nonce);
  const az = makeAuthorizer(LOG, pins, { replayCache: new Set() });
  const r = mk();
  check("R15", "control: a request signed by the holder's key is allowed", allows(az.authorizeSigned(r.requestJson, r.sigB64)));
  check("R15", "ATTACK the same request again -> replayed request", denies(az.authorizeSigned(r.requestJson, r.sigB64), /^replayed request$/));
  check("R15", "ATTACK caller 'worker' signed by the intruder's key -> request signature invalid", (() => { const q = mk({}, AGENTS.intruder.priv, NONCE("b")); return denies(az.authorizeSigned(q.requestJson, q.sigB64), /^request signature invalid$/); })());
  check("R15", "ATTACK a correctly signed request by a non-holder -> caller is not the holder", (() => { const q = mk({ caller: "intruder" }, AGENTS.intruder.priv, NONCE("c")); return denies(az.authorizeSigned(q.requestJson, q.sigB64), /^caller is not the holder$/); })());
  check("R15", "ATTACK unknown caller -> unknown caller", (() => { const q = mk({ caller: "ghost" }, AGENTS.worker.priv, NONCE("d")); return denies(az.authorizeSigned(q.requestJson, q.sigB64), /^unknown caller$/); })());
  // makeAuthzRequest() refuses a short or non-strict nonce, so these two requests are hand-built and genuinely worker-signed.
  const raw = (nonce, over = {}) => rawAuthz({ capId: "cap-worker", resource: "mesh/zoneA/s1", scope: "read", caller: "worker", nonce, headSeq: head.seq, headHash: head.hashHex, ...over }, AGENTS.worker.priv);
  const shortNonce = Buffer.alloc(8, 7).toString("base64"), unpadded = NONCE("e").replace(/=+$/, "");
  check("R15", "the builder refuses the bad nonces an attacker must hand-build", all(throwsWith(() => mk({}, AGENTS.worker.priv, shortNonce), /nonce must be strict base64 of >= 16 bytes/), throwsWith(() => mk({}, AGENTS.worker.priv, unpadded), /nonce must be strict base64 of >= 16 bytes/)));
  check("R15", "ATTACK hand-built request with an 8-byte nonce -> bad nonce", (() => { const q = raw(shortNonce); return denies(az.authorizeSigned(q.requestJson, q.sigB64), /^bad nonce$/); })());
  check("R15", "ATTACK hand-built request with a non-strict (unpadded) 16-byte nonce -> bad nonce", (() => { const q = raw(unpadded); return denies(az.authorizeSigned(q.requestJson, q.sigB64), /^bad nonce$/); })());
  check("R15", "control: a hand-built request with a canonical 16-byte nonce is allowed (the builder adds nothing the verifier relies on)", (() => { const q = raw(NONCE("raw-ok")); return allows(az.authorizeSigned(q.requestJson, q.sigB64)); })());
  check("R15", "ATTACK request bound to a foreign head -> not a prefix of this log", (() => { const q = mk({ headHash: "00".repeat(32) }, AGENTS.worker.priv, NONCE("f")); return denies(az.authorizeSigned(q.requestJson, q.sigB64), /^request head is not a prefix of this log$/); })());
  check("R15", "ATTACK request bound beyond the head -> not a prefix of this log", (() => { const q = mk({ headSeq: head.seq + 1 }, AGENTS.worker.priv, NONCE("g")); return denies(az.authorizeSigned(q.requestJson, q.sigB64), /^request head is not a prefix of this log$/); })());
  check("R15", "ATTACK request bound to another run -> request bound to another log", (() => { const q = mk({ run: "other-run" }, AGENTS.worker.priv, NONCE("h")); return denies(az.authorizeSigned(q.requestJson, q.sigB64), /^request bound to another log$/); })());
  check("R15", "ATTACK scope changed after signing -> request signature invalid", (() => { const q = mk({}, AGENTS.worker.priv, NONCE("i")); return denies(az.authorizeSigned(q.requestJson.replace('"scope":"read"', '"scope":"write"'), q.sigB64), /^request signature invalid$/); })());
  check("R15", "ATTACK non-canonical requestJson -> bad request", (() => { const q = mk({}, AGENTS.worker.priv, NONCE("j")); return denies(az.authorizeSigned(q.requestJson.replace("{", "{ "), q.sigB64), /^bad request$/); })());
  check("R15", "no replay cache configured -> deny (fail closed)", (() => { const q = mk({}, AGENTS.worker.priv, NONCE("k")); return denies(makeAuthorizer(LOG, pins).authorizeSigned(q.requestJson, q.sigB64), /^no replay cache configured$/); })());
  check("R15", "control: a request bound to an OLDER prefix of this log is allowed (authority only shrinks; documented)", (() => { const q = mk({ headSeq: 1, headHash: LOG[0].hashHex }, AGENTS.worker.priv, NONCE("l")); return allows(az.authorizeSigned(q.requestJson, q.sigB64)); })());
  check("R15", "the replay key is (caller, nonce): the same nonce by another caller is not a replay of the first", (() => { const q = mk({ caller: "intruder" }, AGENTS.intruder.priv, NONCE("a")); return denies(az.authorizeSigned(q.requestJson, q.sigB64), /^caller is not the holder$/); })());
});

// =============================================================================
// F15 / R16 — revocation identity
// =============================================================================
block("F15", () => {
  const S = scenario("F15");
  const base = () => { const L = S.loose(); L.append("GRANT", ROOT(S)); L.append("GRANT", WORKER(S)); return L; };
  const Q = (az) => authz(az, "cap-worker", "mesh/zoneA/s1", "read", "worker");
  check("F15", "control: cap-worker authorizes before any REVOKE", allows(Q(makeAuthorizer(base().entries, S.pins))));
  const L1 = base(); L1.append("REVOKE", S.revoke({ capId: "cap-worker", revoker: "intruder" }, AGENTS.intruder.priv));
  const az1 = makeAuthorizer(L1.entries, S.pins);
  check("F15", "any well-formed REVOKE bound to this log revokes (authority only shrinks; design §4.5)", denies(Q(az1), /^revoked: cap-worker$/));
  check("F15", "ATTACK ...but a REVOKE by an unrelated agent is flagged unattributed", hasWarning(az1.warnings, /^REVOKE cap-worker @3 unattributed \(revoker is not the trust root, an issuer in the chain, or the holder\)$/));
  const L2 = base(); L2.append("REVOKE", S.revoke({ capId: "cap-worker", revoker: "orchestrator" }, AGENTS.intruder.priv));
  const az2 = makeAuthorizer(L2.entries, S.pins);
  check("F15", "ATTACK a REVOKE claiming the issuer but signed by another key revokes yet is flagged: bad signature", all(denies(Q(az2), /^revoked: cap-worker$/), hasWarning(az2.warnings, /^REVOKE cap-worker @3 unattributed \(bad or missing revoker signature\)$/)));
  const L3 = base(); L3.append("REVOKE", { capId: "cap-worker" });
  const az3 = makeAuthorizer(L3.entries, S.pins);
  check("F15", "ATTACK the v0.1-shaped REVOKE {capId} is IGNORED (malformed) and does not revoke", all(hasWarning(az3.warnings, /^REVOKE @3 ignored: malformed$/), allows(Q(az3))));
  const L4 = base(); L4.append("REVOKE", makeRevoke({ run: "other-run", nodeId: NODE, capId: "cap-worker", revoker: "orchestrator" }, AGENTS.orchestrator.priv));
  const az4 = makeAuthorizer(L4.entries, S.pins);
  check("F15", "ATTACK a REVOKE bound to another log is IGNORED and does not revoke", all(hasWarning(az4.warnings, /^REVOKE @3 ignored: bound to another log$/), allows(Q(az4))));
  S.node.append("GRANT", ROOT(S)); S.node.append("GRANT", WORKER(S));
  check("F15", "policy node refuses the unattributed REVOKE at append time", throwsWith(() => S.node.append("REVOKE", S.revoke({ capId: "cap-worker", revoker: "intruder" }, AGENTS.intruder.priv)), /^append policy: REVOKE cap-worker @3 unattributed/));
  check("F15", "policy node refuses the v0.1-shaped REVOKE at append time", throwsWith(() => S.node.append("REVOKE", { capId: "cap-worker" }), /^append policy: REVOKE @3 ignored: malformed$/));
  check("F15", "control: the issuer's REVOKE is accepted by the policy node", noThrow(() => S.node.append("REVOKE", S.revoke({ capId: "cap-worker", revoker: "orchestrator" }, AGENTS.orchestrator.priv))));
  const az5 = makeAuthorizer(S.node.entries, S.pins);
  check("F15", "control: ...attributed (no warnings) and the cap is revoked", all(az5.warnings.length === 0 ? true : show(az5.warnings), denies(Q(az5), /^revoked: cap-worker$/)));
});

block("R16", () => {
  const S = scenario("R16");
  const chainLog = () => { const L = S.loose(); L.append("GRANT", ROOT(S)); L.append("GRANT", CHILD(S)); L.append("GRANT", GRANDCHILD(S)); return L; };
  const afterRevoke = (capId, revoker, priv) => { const L = chainLog(); L.append("REVOKE", S.revoke({ capId, revoker }, priv)); return makeAuthorizer(L.entries, S.pins); };
  const attributed = (az) => (az.warnings.length === 0 ? true : show(az.warnings));
  const unattributed = (az, capId) => hasWarning(az.warnings, new RegExp(`^REVOKE ${capId} @4 unattributed \\(revoker is not the trust root, an issuer in the chain, or the holder\\)$`));
  const G = (az) => authz(az, "cap-grandchild", "mesh/a/b/x", "read", "deployer");
  for (const [who, priv] of [["deployer", AGENTS.deployer.priv], ["worker", AGENTS.worker.priv], ["orchestrator", AGENTS.orchestrator.priv], ["trust-root", trustRoot.priv]]) {
    const az = afterRevoke("cap-grandchild", who, priv);
    check("R16", `control: REVOKE of the grandchild by ${who} (holder / issuer / ancestor issuer / trust root) is attributed and revokes`, all(attributed(az), denies(G(az), /^revoked: cap-grandchild$/)));
  }
  const azI = afterRevoke("cap-grandchild", "intruder", AGENTS.intruder.priv);
  check("R16", "ATTACK REVOKE of the grandchild by an agent outside its chain revokes (set semantics) but is unattributed", all(denies(G(azI), /^revoked: cap-grandchild$/), unattributed(azI, "cap-grandchild")));
  const azUp = afterRevoke("cap-root", "worker", AGENTS.worker.priv);
  check("R16", "ATTACK a descendant holder revoking its ANCESTOR is unattributed (worker is neither issuer nor holder of cap-root)", all(unattributed(azUp, "cap-root"), denies(authz(azUp, "cap-root", "mesh", "read", "orchestrator"), /^revoked: cap-root$/)));
  const azGhost = afterRevoke("ghost-cap", "trust-root", trustRoot.priv);
  check("R16", "a trust-root REVOKE of an unknown capId is recorded, attributed and harmless", all(attributed(azGhost), azGhost.revoked.has("ghost-cap") ? true : "not recorded", allows(G(azGhost))));
  const azGhost2 = afterRevoke("ghost-cap", "orchestrator", AGENTS.orchestrator.priv);
  check("R16", "an agent REVOKE of an unknown capId is unattributed (no signed GRANT puts the agent in any chain)", all(unattributed(azGhost2, "ghost-cap"), allows(G(azGhost2))));
  S.node.append("GRANT", ROOT(S)); S.node.append("GRANT", CHILD(S)); S.node.append("GRANT", GRANDCHILD(S));
  check("R16", "policy node refuses the upward REVOKE", throwsWith(() => S.node.append("REVOKE", S.revoke({ capId: "cap-root", revoker: "worker" }, AGENTS.worker.priv)), /^append policy: REVOKE cap-root @4 unattributed/));
  check("R16", "control: policy node accepts the holder's REVOKE of its own cap", noThrow(() => S.node.append("REVOKE", S.revoke({ capId: "cap-grandchild", revoker: "deployer" }, AGENTS.deployer.priv))));
});

// =============================================================================
// F16 / R7 / R8 — equivocation detector: soundness and attribution kinds
// =============================================================================
block("F16", () => {
  const W = mkWitnesses("F16", ["w1", "w2", "w3"]);
  const k1 = ed("F16|n1"), k2 = ed("F16|n2"), e1 = ml("F16|epoch-n1"), e2 = ml("F16|epoch-n2");
  const n1 = makeNode("n1", RUN, { ed: k1 }), n2 = makeNode("n2", RUN, { ed: k2 });
  n1.append("CLAIM", { claimId: "a1" }); n1.append("CLAIM", { claimId: "a2" });
  n2.append("CLAIM", { claimId: "b1" }); n2.append("CLAIM", { claimId: "b2" });
  const A1 = makeAnchor(n1, { epoch: 1, epochKp: e1, witnesses: W, k: K, deterministic: true });
  const A2 = makeAnchor(n2, { epoch: 1, epochKp: e2, witnesses: W, k: K, deterministic: true });
  const pins1 = pinsFor(n1, { epochPubs: { "1": e1.pubB64 }, witnesses: W }), pins2 = pinsFor(n2, { epochPubs: { "1": e2.pubB64 }, witnesses: W });
  check("F16", "control: both honest single-node logs verify (same run, same seq, different nodeId, different heads)", all(accepts(verifyLog(n1.entries, [A1], pins1)), accepts(verifyLog(n2.entries, [A2], pins2)), JSON.parse(A1.cstr).seq === JSON.parse(A2.cstr).seq ? true : "seqs differ", JSON.parse(A1.cstr).headHash !== JSON.parse(A2.cstr).headHash ? true : "heads equal"));
  check("F16", "the shared witnesses cosigned both", ids(A1) === "w1,w2,w3" && ids(A2) === "w1,w2,w3");
  check("F16", "two HONEST nodes sharing witnesses never cause a false accusation (pins of n1)", detectEquivocation([A1, A2], pins1, [n1.entries, n2.entries]).fork === false);
  check("F16", "...nor under the pins of n2", detectEquivocation([A1, A2], pins2, [n1.entries, n2.entries]).fork === false);
  const fork = forkFrom(n1, 1, ["evil"]);
  const B = forgeAnchor(n1, { seq: 2, epoch: 1, epochKp: e1, prevAnchorHash: genesisAnchor(RUN, "n1"), log: fork, signers: W });
  const d = detectEquivocation([A1, A2, B], pins1, [n1.entries, n2.entries, fork]);
  check("F16", "control: a GENUINE fork by n1 is attributed (coordinator + the witnesses that signed both)", d.fork === true && d.forks.some((f) => f.kind === "coordinator" && f.seq === 2) && ["w1", "w2", "w3"].every((id) => d.forks.some((f) => f.kind === "witness" && f.witnessId === id)), d.forks);
  check("F16", "...every reported fork names n1 and none involves n2's anchor", d.forks.every((f) => f.nodeId === "n1" && f.run === RUN && !f.anchorHashes.includes(anchorHash(A2.cstr))), d.forks);
});

block("R7", () => {
  const S = scenario("R7"); const { node, pins, witnesses } = S;
  node.append("CLAIM", { claimId: "c1" }); node.append("CLAIM", { claimId: "c2" });
  const A = S.anchor({ epoch: 1, epochKp: S.ep1 });
  const fork = forkFrom(node, 1, ["evil"]);
  const B = forgeAnchor(node, { seq: 2, epoch: 1, epochKp: S.ep1, prevAnchorHash: genesisAnchor(RUN, NODE), log: fork, signers: witnesses });
  check("R7", "control: the node-signed fork is attributed", detectEquivocation([A, B], pins).fork === true);
  const relabel = { ...B, cstr: jcs({ ...JSON.parse(B.cstr), nodeId: "n2" }) };
  check("R7", "an anchor of another nodeId is ignored under these pins (even with the same seq and a different head)", detectEquivocation([A, relabel], pins).fork === false);
  const otherEd = { ...B, nodeEdSig: edSign(AGENTS.intruder.priv, TAG.anchorEd + B.cstr) };
  check("R7", "an artefact the coordinator did not Ed25519-sign is ignored: no witness is accused for it", detectEquivocation([A, otherEd], pins).fork === false);
  const otherMl = { ...B, nodeMldsaSig: mldsaSign(ml("R7|rogue-epoch").sk, TAG.anchorNode + B.cstr, { deterministic: true }) };
  check("R7", "an artefact without a valid node ML-DSA signature under a pinned/committed epoch key is ignored", detectEquivocation([A, otherMl], pins).fork === false);
  const unpinnedEpoch = forgeAnchor(node, { seq: 2, epoch: 1, epochKp: S.ep2, prevAnchorHash: genesisAnchor(RUN, NODE), log: fork, signers: witnesses });
  check("R7", "an anchor under an epoch key that is neither pinned nor committed to is ignored", detectEquivocation([A, unpinnedEpoch], pins).fork === false);
  const notPinnedWitness = { ...B, witnessSigs: [{ id: "w9", sigB64: witnessSign(witnesses[0].kp, B.cstr, { deterministic: true }) }] };
  const d = detectEquivocation([A, notPinnedWitness], pins);
  check("R7", "a witness id outside the pins is never named; the coordinator still is", d.fork === true && d.forks.every((f) => f.kind === "coordinator"), d.forks);
  check("R7", "every fork record carries (run, nodeId)", d.forks.every((f) => f.run === RUN && f.nodeId === NODE));
});

block("R8", () => {
  const S = scenario("R8"); const { node, pins, witnesses } = S;
  node.append("CLAIM", { claimId: "c1" }); node.append("CLAIM", { claimId: "c2" });
  const A = S.anchor({ epoch: 1, epochKp: S.ep1 });              // w1,w2,w3
  const fork = forkFrom(node, 1, ["evil"]);
  const B = forgeAnchor(node, { seq: 2, epoch: 1, epochKp: S.ep1, prevAnchorHash: genesisAnchor(RUN, NODE), log: fork, signers: [witnesses[2]] }); // w3 only: below quorum
  check("R8", "B alone does not verify (witness quorum 1/2)", rejects(verifyAnchor(B, pins), /^witness quorum 1\/2$/));
  const d = detectEquivocation([A, B], pins);
  check("R8", "coordinator kind: the coordinator is named even though B never reached quorum (it signed both heads)", d.forks.some((f) => f.kind === "coordinator" && f.seq === 2 && f.heads.length === 2 && f.heads[0] !== f.heads[1]), d.forks);
  check("R8", "witness kind: only w3, who cosigned both, is named", d.forks.filter((f) => f.kind === "witness").map((f) => f.witnessId).join() === "w3", d.forks);
  check("R8", "control: honest anchors give neither kind", detectEquivocation([A], pins).forks.length === 0);
});

// =============================================================================
// R9 — run / nodeId bound into every entry
// =============================================================================
block("R9", () => {
  const S = scenario("R9"); const { node, pins } = S;
  node.append("CLAIM", { claimId: "c1" }); node.append("CLAIM", { claimId: "c2" }); node.append("CLAIM", { claimId: "c3" });
  const A = S.anchor({ epoch: 1, epochKp: S.ep1 });
  const LOG = node.entries.slice();
  check("R9", "control: honest log verifies", accepts(verifyLog(LOG, [A], pins)));
  const e2 = LOG[1];
  check("R9", "run and nodeId are inside the hash preimage of every entry", sha256(entryPreimage(RUN, NODE, e2.prevHash, e2.seq, e2.type, e2.bodyJson)) === e2.hashHex && entryPreimage(RUN, NODE, e2.prevHash, e2.seq, e2.type, e2.bodyJson).startsWith(`${TAG.entry}${RUN}|${NODE}|`));
  check("R9", "ATTACK entry @2 relabelled to another run -> run/node mismatch", rejects(verifyLog([LOG[0], { ...e2, run: "other-run" }, LOG[2]], [A], pins), /^entry @2 run\/node mismatch$/));
  check("R9", "ATTACK entry @3 relabelled to another node -> run/node mismatch", rejects(verifyLog([LOG[0], LOG[1], { ...LOG[2], node: "n2" }], [A], pins), /^entry @3 run\/node mismatch$/));
  const n2 = makeNode("n2", RUN, { ed: S.nodeKey }); n2.append("CLAIM", { claimId: "c1" }); // same key, other node id
  check("R9", "ATTACK an entry of another node (same key, same run) spliced in at seq 1 -> mismatch at seq 1 (genesis is bound too)", rejects(verifyLog([n2.entries[0], LOG[1], LOG[2]], [A], pins), /^entry @1 run\/node mismatch$/));
  const other = makeNode(NODE, "other-run", { ed: S.nodeKey }); other.append("CLAIM", { claimId: "c1" });
  check("R9", "ATTACK a log of the same node id in another run, presented under these pins -> mismatch at seq 1", rejects(verifyLog(other.entries, [A], pins), /^entry @1 run\/node mismatch$/));
  const relabelHashed = (() => { const prev = LOG[0].hashHex, hashHex = sha256(entryPreimage("other-run", NODE, prev, 2, e2.type, e2.bodyJson)); return { ...e2, run: "other-run", hashHex, edSig: edSign(S.nodeKey.priv, TAG.entrySig + hashHex) }; })();
  check("R9", "ATTACK insider re-hashes and re-signs a relabelled entry -> still run/node mismatch (checked against pins)", rejects(verifyLog([LOG[0], relabelHashed, LOG[2]], [A], pins), /^entry @2 run\/node mismatch$/));
});

// =============================================================================
// R18 — pre-rotation commitments
// =============================================================================
block("R18", () => {
  const S = scenario("R18"); const { node, pins, witnesses } = S;
  node.append("CLAIM", { claimId: "c1" }); const A1 = S.anchor({ epoch: 1, epochKp: S.ep1 });            // seq 1, epoch 1 open
  node.append("CLAIM", { claimId: "c2" });
  const noCommit = forgeAnchor(node, { seq: 2, epoch: 2, epochKp: S.ep2, prevAnchorHash: anchorHash(A1.cstr), log: node.entries });
  check("R18", "ATTACK witness refuses epoch 2 without a prior rotation commitment", rejects(witnesses[0].cosign(reqOf(noCommit), node.entries.slice(1), []), /^epoch 2 started without a rotation commitment$/));
  const A2 = S.anchor({ epoch: 1, epochKp: S.ep1, rotateTo: S.ep2 });                                      // seq 2, closes epoch 1
  // Independent recomputation (node:crypto, literal tag from the design): sha256( utf8("PCMC/v2/next-epoch-key|") || raw 1952-byte next key ).
  const independent = createHash("sha256").update(Buffer.from("PCMC/v2/next-epoch-key|", "utf8")).update(Buffer.from(ub64Strict(S.ep2.pubB64))).digest("hex");
  check("R18", "control: the closing anchor's nextEpochKeyHash equals an INDEPENDENT sha256(tag || raw next key) (and src's nextEpochKeyHash agrees)", JSON.parse(A2.cstr).nextEpochKeyHash === independent && nextEpochKeyHash(S.ep2.pubB64) === independent, { got: JSON.parse(A2.cstr).nextEpochKeyHash, independent });
  node.append("CLAIM", { claimId: "c3" });
  const sameEpoch = forgeAnchor(node, { seq: 3, epoch: 1, epochKp: S.ep1, prevAnchorHash: anchorHash(A2.cstr), log: node.entries });
  check("R18", "ATTACK witness refuses a same-epoch anchor after the closing anchor", rejects(witnesses[0].cosign(reqOf(sameEpoch), node.entries.slice(2), []), /^epoch 1 is closed by a rotation commitment; expected epoch 2$/));
  const wrongKey = forgeAnchor(node, { seq: 3, epoch: 2, epochKp: S.ep3, prevAnchorHash: anchorHash(A2.cstr), log: node.entries });
  check("R18", "ATTACK witness refuses epoch 2 under a key that does not match the commitment", rejects(witnesses[0].cosign(reqOf(wrongKey), node.entries.slice(2), []), /^epoch 2 key does not match the rotation commitment$/));
  const skipped = forgeAnchor(node, { seq: 3, epoch: 3, epochKp: S.ep3, prevAnchorHash: anchorHash(A2.cstr), log: node.entries });
  check("R18", "ATTACK witness refuses a skipped epoch", rejects(witnesses[0].cosign(reqOf(skipped), node.entries.slice(2), []), /^epoch 3 after epoch 1 \(skipped or decreased\)$/));
  const A3 = S.anchor({ epoch: 2, epochKp: S.ep2 });                                                        // seq 3, honest rotation
  check("R18", "control: the honest epoch-2 anchor is cosigned by all three witnesses", ids(A3) === "w1,w2,w3", ids(A3));
  const LOG = node.entries.slice();
  const r = verifyLog(LOG, [A1, A2, A3], pins);
  check("R18", "control: a verifier with ONLY epoch 1 pinned accepts the rotation (epoch-2 key derived from the commitment)", all(accepts(r), r.epoch === 2 ? true : `epoch ${r.epoch}`, r.pendingRotation === false ? true : "pendingRotation"));
  check("R18", "control: a verifier with epoch 2 pinned to the committed key accepts", accepts(verifyLog(LOG, [A1, A2, A3], { ...pins, epochPubs: { "1": S.ep1.pubB64, "2": S.ep2.pubB64 } })));
  check("R18", "ATTACK a verifier with epoch 2 pinned to a DIFFERENT key rejects", rejects(verifyLog(LOG, [A1, A2, A3], { ...pins, epochPubs: { "1": S.ep1.pubB64, "2": S.ep3.pubB64 } }), /^anchor bad: epoch 2 key does not match pin$/));
  check("R18", "ATTACK verifier: same-epoch anchor after the closing anchor", rejects(verifyLog(LOG, [A1, A2, sameEpoch], pins), /^anchor bad: epoch 1 is closed by a rotation commitment; expected epoch 2$/));
  check("R18", "ATTACK verifier: epoch 2 under a key that does not match the commitment", rejects(verifyLog(LOG, [A1, A2, wrongKey], pins), /^anchor bad: epoch 2 key does not match the rotation commitment$/));
  check("R18", "ATTACK verifier: skipped epoch", rejects(verifyLog(LOG, [A1, A2, skipped], pins), /^anchor bad: epoch 3 after epoch 1 \(skipped or decreased\)$/));
  check("R18", "ATTACK verifier: epoch 2 without a commitment", rejects(verifyLog(LOG.slice(0, 2), [A1, noCommit], pins), /^anchor bad: epoch 2 started without a rotation commitment$/));
  check("R18", "verifyLog reports pendingRotation after a closing anchor", verifyLog(LOG.slice(0, 2), [A1, A2], pins).pendingRotation === true);
  check("R18", "standalone verifyAnchor needs the epoch key pinned (no commitment context)", all(rejects(verifyAnchor(A3, pins), /^epoch 2 key not pinned$/), accepts(verifyAnchor(A3, { ...pins, epochPubs: { "1": S.ep1.pubB64, "2": S.ep2.pubB64 } }))));
  check("R18", "nextEpochKeyHash rejects a malformed key", throwsWith(() => nextEpochKeyHash("not-a-key"), /bad ML-DSA-65 public key/));
  // Key reuse (stepEpoch): a rotation commitment may never point at a key this log already used.
  const selfCommit = forgeAnchor(node, { seq: 1, epoch: 1, epochKp: S.ep1, prevAnchorHash: genesisAnchor(RUN, NODE), log: LOG, next: nextEpochKeyHash(S.ep1.pubB64), signers: witnesses });
  check("R18", "ATTACK verifier: an epoch-1 anchor committing to the epoch-1 key itself -> rotation commitment to a key this log already used", rejects(verifyLog(LOG.slice(0, 1), [selfCommit], pins), /^anchor bad: rotation commitment to a key this log already used$/));
  const backCommit = forgeAnchor(node, { seq: 3, epoch: 2, epochKp: S.ep2, prevAnchorHash: anchorHash(A2.cstr), log: LOG, next: nextEpochKeyHash(S.ep1.pubB64), signers: witnesses });
  check("R18", "ATTACK verifier: an epoch-2 anchor committing BACK to the epoch-1 key -> rotation commitment to a key this log already used", rejects(verifyLog(LOG, [A1, A2, backCommit], pins), /^anchor bad: rotation commitment to a key this log already used$/));
  const fwdCommit = forgeAnchor(node, { seq: 3, epoch: 2, epochKp: S.ep2, prevAnchorHash: anchorHash(A2.cstr), log: LOG, next: nextEpochKeyHash(S.ep3.pubB64), signers: witnesses });
  const rf = verifyLog(LOG, [A1, A2, fwdCommit], pins);
  check("R18", "control: the same anchor committing to a FRESH key (epoch 3) is accepted, pendingRotation reported", all(accepts(rf), rf.pendingRotation === true ? true : "pendingRotation not set"));
  node.append("CLAIM", { claimId: "c4" }); const L4 = node.entries.slice();
  const wSelf = forgeAnchor(node, { seq: 4, epoch: 2, epochKp: S.ep2, prevAnchorHash: anchorHash(A3.cstr), log: L4, next: nextEpochKeyHash(S.ep2.pubB64) });
  check("R18", "ATTACK witness refuses an anchor committing to its CURRENT epoch key", rejects(witnesses[0].cosign(reqOf(wSelf), L4.slice(3), []), /^rotation commitment to a key this log already used$/));
  const wFwd = forgeAnchor(node, { seq: 4, epoch: 2, epochKp: S.ep2, prevAnchorHash: anchorHash(A3.cstr), log: L4, next: nextEpochKeyHash(S.ep3.pubB64) });
  check("R18", "control: the witness cosigns the same anchor committing to a fresh key", accepts(witnesses[0].cosign(reqOf(wFwd), L4.slice(3), [])));
  const wBack = forgeAnchor(node, { seq: 4, epoch: 2, epochKp: S.ep2, prevAnchorHash: anchorHash(A3.cstr), log: L4, next: nextEpochKeyHash(S.ep1.pubB64) });
  const rb = witnesses[1].cosign(reqOf(wBack), L4.slice(3), []);
  // Found by this battery and FIXED in v0.2: the witness's persisted state carried only its current key, so it did not refuse a
  // commitment back to the PREVIOUS epoch key (verifyLog, which tracks every key the log used, refused it above). The witness now
  // persists every key the log used (`usedKeys`) and refuses the back-commitment too, so it never lends a signature to an anchor
  // every verifier rejects.
  check("R18", "a witness refuses a commitment back to the previous epoch key (it tracks every key the log used, like verifyLog)", rb.ok === false && /rotation commitment to a key this log already used/.test(rb.why) ? true : show(rb));
});

// =============================================================================
// R19 / R20 — duplicates fail closed
// =============================================================================
block("R19", () => {
  const S = scenario("R19"); const L = S.loose();
  const capA = (toAgent) => S.grant({ capId: "cap-a", parentCapId: "cap-root", issuer: "orchestrator", toAgent, resource: "mesh/a", scopes: ["read"] }, AGENTS.orchestrator.priv);
  L.append("GRANT", ROOT(S)); L.append("GRANT", capA("worker")); L.append("GRANT", capA("intruder"));
  L.append("GRANT", S.grant({ capId: "cap-a-child", parentCapId: "cap-a", issuer: "worker", toAgent: "deployer", resource: "mesh/a/b", scopes: ["read"] }, AGENTS.worker.priv));
  const az = makeAuthorizer(L.entries, S.pins);
  check("R19", "ATTACK two signed GRANTs with one capId are BOTH void (no last-write-wins shadowing)", all(hasWarning(az.warnings, /^GRANT cap-a @2 void: duplicate capId$/), hasWarning(az.warnings, /^GRANT cap-a @3 void: duplicate capId$/)));
  check("R19", "ATTACK neither holder can use cap-a", all(denies(authz(az, "cap-a", "mesh/a/x", "read", "worker"), /^void grant: duplicate capId$/), denies(authz(az, "cap-a", "mesh/a/x", "read", "intruder"), /^void grant: duplicate capId$/)));
  check("R19", "ATTACK the descendant is void too: parent void", denies(authz(az, "cap-a-child", "mesh/a/b/x", "read", "deployer"), /^void grant: parent void$/));
  check("R19", "control: the root is unaffected", allows(authz(az, "cap-root", "mesh/a", "read", "orchestrator")));
  S.node.append("GRANT", ROOT(S)); S.node.append("GRANT", capA("worker"));
  check("R19", "policy node refuses the duplicate at append time", throwsWith(() => S.node.append("GRANT", capA("intruder")), /^append policy: GRANT cap-a @3 void: duplicate capId$/));
  const L2 = S.loose(); L2.append("GRANT", ROOT(S)); L2.append("GRANT", capA("worker"));
  L2.append("GRANT", { ...capA("intruder"), issuerSig: edSign(AGENTS.intruder.priv, "junk") }); // unsigned duplicate: IGNORED, not a capId occurrence
  const az2 = makeAuthorizer(L2.entries, S.pins);
  check("R19", "control: an IGNORED (badly signed) duplicate does not void the legitimate cap", all(hasWarning(az2.warnings, /^GRANT @3 ignored: issuer signature invalid$/), allows(authz(az2, "cap-a", "mesh/a/x", "read", "worker"))));
});

block("R20", () => {
  const S = scenario("R20"); const { node, pins, witnesses } = S;
  node.append("CLAIM", { claimId: "c1" }); const A = S.anchor({ epoch: 1, epochKp: S.ep1 });
  check("R20", "control: distinct witness keys -> pins valid, anchor verifies", all(accepts(verifyPins(pins)), accepts(verifyAnchor(A, pins))));
  const dup = { ...pins, witnessPubs: { ...pins.witnessPubs, w2: pins.witnessPubs.w1 } };
  check("R20", "ATTACK two witness ids sharing one key -> pins: duplicate witness keys", rejects(verifyPins(dup), /^pins: duplicate witness keys$/));
  const twoIdsOneKey = { ...A, witnessSigs: [{ id: "w1", sigB64: witnessSign(witnesses[0].kp, A.cstr, { deterministic: true }) }, { id: "w2", sigB64: witnessSign(witnesses[0].kp, A.cstr, { deterministic: true }) }] };
  check("R20", "ATTACK one key counted under two ids would reach quorum; the pins rule refuses first", rejects(verifyAnchor(twoIdsOneKey, dup), /^pins: duplicate witness keys$/));
  check("R20", "control: under honest pins the same artefact is one witness -> witness quorum 1/2", rejects(verifyAnchor(twoIdsOneKey, pins), /^witness quorum 1\/2$/));
  check("R20", "ATTACK a witness key equal to an epoch key -> rejected", rejects(verifyPins({ ...pins, witnessPubs: { ...pins.witnessPubs, w1: S.ep1.pubB64 } }), /^pins: witness key equals an epoch key$/));
  check("R20", "ATTACK duplicate epoch keys -> rejected", rejects(verifyPins({ ...pins, epochPubs: { "1": S.ep1.pubB64, "2": S.ep1.pubB64 } }), /^pins: duplicate epoch keys$/));
  check("R20", "ATTACK an agent key equal to the trust-root key -> rejected", rejects(verifyPins({ ...pins, agentPubs: { ...pins.agentPubs, worker: trustRoot.pubB64 } }), /^pins: agent keys must be distinct and differ from the trust root$/));
  check("R20", "ATTACK two agents sharing one key -> rejected", rejects(verifyPins({ ...pins, agentPubs: { ...pins.agentPubs, worker: pins.agentPubs.deployer } }), /^pins: agent keys must be distinct and differ from the trust root$/));
  check("R20", "ATTACK an agent named trust-root -> rejected", rejects(verifyPins({ ...pins, agentPubs: { ...pins.agentPubs, "trust-root": ed("R20|x").pubB64 } }), /^pins: bad agentPubs$/));
});

na("R21", "key erasure in a garbage-collected runtime is best-effort and not observable from JavaScript; eraseKey() exists but no test can prove the bytes are gone");
na("R22", "the vacuous S5 ('plaintext not in ciphertext') was dropped; the replacement is the challenge seal-recovery condition, outside this file");

// ---------------------------------------------------------------------------- summary
for (const id of ALL_IDS) if (!perId.has(id)) check(id, "no executed check for this id (block aborted before its first check?)", false, "coverage gap");
const idsCovered = ALL_IDS.filter((id) => perId.has(id)).length;
console.log(`\nSUMMARY checks=${nPass + nFail} pass=${nPass} fail=${nFail} n/a=${nNA} (${naIds.join(", ")}) ids=${idsCovered}/${ALL_IDS.length}`);
if (nFail) console.log(`${nFail} FAILED in ids [${[...failedIds].join(", ")}]: ${nDefectFail} documented DEFECT check(s), ${nFail - nDefectFail} other`);
process.exit(nFail ? 1 : 0);
