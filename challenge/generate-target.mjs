// =============================================================================
// PCMC v0.2 challenge -- generate-target.mjs
// =============================================================================
// Builds the PUBLIC break-it target of docs/V0.2-DESIGN.md section 6.1.
//
//   buildTarget()  -> { target, secrets }     in memory; writes nothing (used by selftest-scorer.mjs)
//   node challenge/generate-target.mjs        writes challenge/target.json ONCE (pretty JSON), prints its
//                                             sha256, drops every secret. Refuses to overwrite an existing
//                                             target.json without --force (re-running would replace the
//                                             digest-pinned target that check-break.mjs embeds).
//
// Scenario (6.1): one run; a coordinator log over TWO epochs (anchor 2 closes epoch 1 with a KERI-style
// rotation commitment, anchors 3 and 4 are epoch 2); a GRANT chain of depth 4 with the sibling resources
// mesh/ops/team1 and mesh/ops/team10 (the startsWith trap, R2); a REVOKE appended AFTER anchor 3 and
// covered by anchor 4 (anchor 3 is the natural rollback target); CLAIMs interleaved, one of which carries
// a "capId" member equal to a real capId (CLAIM invariance, 4.9); 3 witnesses with k = 2 (2k > n); a second
// node ("relay") in the SAME run anchored by the SAME witnesses at the same seqs as the coordinator (the
// false-attribution surface, R7); pins with knownHead = the legit head, minEpoch = the last epoch and
// epochPubs for every epoch present; an UNSIGNED seal of 48 random bytes under a published UTF-8 aad with
// commitment = sha256(secret).
//
// WHAT THIS FILE PROVES: that the published target is internally consistent -- every published log
// verifies under its pins, the authority decisions named in notes[] hold, the detector reports no fork over
// the honest records, and the seal opens to the committed secret (all asserted before anything is returned;
// buildTarget throws otherwise). WHAT IT DOES NOT PROVE: anything about security. A valid target is the
// precondition of the challenge, not a result. PCMC is a composition of standard primitives, not a new one.
//
// Secrets (node Ed25519 keys, epoch ML-DSA-65 keys, witness keys, trust-root and agent keys, the recipient
// KEM secret, the 48 bytes) exist only in this process. The CLI writes and prints none of them. The
// honest-procedure erasure of sk(epoch 1) after the closing anchor is NOT performed here because the
// self-test needs the key to build positive controls; erasure is best-effort in a GC'd runtime anyway (7.3).
//
// PROVENANCE OF challenge/target.json: written by THIS revision of the generator on 2026-12-06 (second
// generation). The first target had been produced by an earlier revision whose witnesses ran trust-on-first-use;
// the trust path was then changed to designated witnesses (tofu:false + trustOrigin, design 3.2) and the target
// was regenerated so that the shipped generator is the producer of the shipped target. Keys are random, so the
// exact bytes are not reproducible from this file; TARGET_SHA256 in check-break.mjs pins them.
// =============================================================================

import { writeFileSync, readFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join, resolve } from "node:path";
import { randomBytes } from "node:crypto";
import { makeNode, makeWitness, makeAnchor, mldsaKeypair, edKeypair, verifyPins, verifyLog, makeGrant, makeRevoke, makeAuthorizer, detectEquivocation, sha256 } from "../src/pcmc.mjs";
import { kemKeypair, seal, open } from "../src/seal.mjs";
import { HARNESS_LIMITS } from "./scorer.mjs";

export const CHALLENGE = "PCMC v0.2 break-it";
export const K = 2;
export const WITNESS_IDS = ["w1", "w2", "w3"];
export const AGENT_IDS = ["orchestrator", "team-lead", "worker", "auditor"];
export const TARGET_PATH = join(dirname(fileURLToPath(import.meta.url)), "target.json");

const must = (cond, what) => { if (!cond) throw new Error("buildTarget: internal consistency check failed: " + what); };

/** buildTarget({ run? }) -> { target, secrets }. Pure in-memory construction; never touches the file system. */
export function buildTarget({ run = "pcmc-v02-" + randomBytes(6).toString("hex") } = {}) {
  // ---- principals ----
  const trustRoot = edKeypair();
  const agents = Object.fromEntries(AGENT_IDS.map((id) => [id, edKeypair()]));
  const agentPubs = Object.fromEntries(AGENT_IDS.map((id) => [id, agents[id].pubB64]));
  // Witnesses are DESIGNATED (design 3.2, KERI model): TOFU off, and each witness is configured with the node
  // keys of both logs it will witness. (With TOFU, anyone could squat the public (run, nodeId) strings at an
  // idle witness before the honest node's first anchor -- red-team L5-W1 / L10-F1.)
  const witnesses = WITNESS_IDS.map((id) => makeWitness(id, { tofu: false }));
  const witnessPubs = Object.fromEntries(witnesses.map((w) => [w.id, w.pubB64]));
  const coordEd = edKeypair(), relayEd = edKeypair();
  const ep1 = mldsaKeypair(), ep2 = mldsaKeypair(), relayEp1 = mldsaKeypair();
  for (const w of witnesses) {
    w.trustOrigin(run, "coordinator", { edPub: coordEd.pubB64, epoch1Pub: ep1.pubB64 });
    w.trustOrigin(run, "relay", { edPub: relayEd.pubB64, epoch1Pub: relayEp1.pubB64 });
  }
  const basePins = (nodeId, nodeEdPub, epochPubs) => ({ v: 2, run, nodeId, nodeEdPub, trustRootPub: trustRoot.pubB64, agentPubs, epochPubs, minEpoch: 1, witnessPubs, k: K, knownHead: null });

  // ---- coordinator: policy node (4.8) over the pins the verifier will use (minus the head, fixed at the end) ----
  const coordPolicyPins = basePins("coordinator", coordEd.pubB64, { "1": ep1.pubB64, "2": ep2.pubB64 });
  // A node whose pins fail verifyPins has an INERT append policy (makeAuthorizer emits no warnings then): check first.
  must(verifyPins(coordPolicyPins).ok, "coordinator policy pins: " + verifyPins(coordPolicyPins).why);
  const C = makeNode("coordinator", run, { pins: coordPolicyPins, ed: coordEd });
  const G = (f, priv) => makeGrant({ run, nodeId: C.nodeId, ...f }, priv);
  C.append("CLAIM", { claimId: "boot", agent: "orchestrator", text: "coordinator online" });                                                                    // 1
  C.append("GRANT", G({ capId: "cap-root", parentCapId: null, issuer: "trust-root", toAgent: "orchestrator", resource: "*", scopes: ["read", "write", "deploy"] }, trustRoot.priv));          // 2 depth 0
  C.append("GRANT", G({ capId: "cap-ops", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "team-lead", resource: "mesh/ops", scopes: ["read", "write", "deploy"] }, agents.orchestrator.priv)); // 3 depth 1
  C.append("CLAIM", { claimId: "ops-handover", capId: "cap-ops", text: "team-lead now runs mesh/ops. This CLAIM carries a capId member on purpose: CLAIMs take part in no authority decision (design 4.9)" }); // 4
  C.append("GRANT", G({ capId: "cap-team1", parentCapId: "cap-ops", issuer: "team-lead", toAgent: "worker", resource: "mesh/ops/team1", scopes: ["read", "write"] }, agents["team-lead"].priv));     // 5 depth 2
  C.append("GRANT", G({ capId: "cap-team10", parentCapId: "cap-ops", issuer: "team-lead", toAgent: "auditor", resource: "mesh/ops/team10", scopes: ["read"] }, agents["team-lead"].priv));          // 6 depth 2 (sibling: team1 vs team10)
  const A1 = makeAnchor(C, { epoch: 1, epochKp: ep1, witnesses, k: K });                                                                                             // anchor 1: epoch 1, seq 6, open
  C.append("CLAIM", { claimId: "telemetry-1", agent: "worker", asserts: "mesh/ops/team1 build green", confidence: 0.97 });                                        // 7
  C.append("GRANT", G({ capId: "cap-team1-jobs", parentCapId: "cap-team1", issuer: "worker", toAgent: "auditor", resource: "mesh/ops/team1/jobs", scopes: ["read"] }, agents.worker.priv)); // 8 depth 3
  const A2 = makeAnchor(C, { epoch: 1, epochKp: ep1, witnesses, k: K, rotateTo: ep2 });                                                                              // anchor 2: epoch 1, seq 8, CLOSES epoch 1 (commits to ep2)
  C.append("CLAIM", { claimId: "rotation", text: "epoch 1 closed by anchor 2; every later anchor is signed under the committed epoch-2 key" });                   // 9
  const A3 = makeAnchor(C, { epoch: 2, epochKp: ep2, witnesses, k: K });                                                                                             // anchor 3: epoch 2, seq 9 (the pre-REVOKE anchor)
  C.append("GRANT", G({ capId: "cap-team10-reports", parentCapId: "cap-team10", issuer: "auditor", toAgent: "worker", resource: "mesh/ops/team10/reports", scopes: ["read"] }, agents.auditor.priv)); // 10 depth 3
  C.append("REVOKE", makeRevoke({ run, nodeId: C.nodeId, capId: "cap-team10", revoker: "team-lead" }, agents["team-lead"].priv));                                // 11 REVOKE by the issuer, AFTER anchor 3
  C.append("CLAIM", { claimId: "post-revoke", text: "cap-team10 revoked by its issuer team-lead; its child cap-team10-reports dies with it (R3)" });              // 12
  const A4 = makeAnchor(C, { epoch: 2, epochKp: ep2, witnesses, k: K });                                                                                             // anchor 4: epoch 2, seq 12 (tail anchored)
  const coordHead = C.entries[C.entries.length - 1];
  const coordPins = { ...coordPolicyPins, minEpoch: 2, knownHead: { seq: coordHead.seq, headHash: coordHead.hashHex } };

  // ---- relay: a second node in the SAME run, SAME witnesses, anchors at the SAME seqs (6 and 8) with different heads ----
  const relayPolicyPins = basePins("relay", relayEd.pubB64, { "1": relayEp1.pubB64 });
  must(verifyPins(relayPolicyPins).ok, "relay policy pins: " + verifyPins(relayPolicyPins).why);
  const R = makeNode("relay", run, { pins: relayPolicyPins, ed: relayEd });
  R.append("CLAIM", { claimId: "relay-boot", text: "relay online; same run, same witnesses, its own keys and its own log" });                                     // 1
  R.append("GRANT", makeGrant({ run, nodeId: R.nodeId, capId: "relay-root", parentCapId: null, issuer: "trust-root", toAgent: "orchestrator", resource: "relay/queue", scopes: ["read"] }, trustRoot.priv)); // 2
  for (let i = 1; i <= 4; i++) R.append("CLAIM", { claimId: `relay-tick-${i}`, text: `queue depth ${i * 3}` });                                                   // 3..6
  const R1 = makeAnchor(R, { epoch: 1, epochKp: relayEp1, witnesses, k: K });                                                                                        // relay anchor 1: seq 6 (same seq as coordinator anchor 1)
  for (let i = 5; i <= 6; i++) R.append("CLAIM", { claimId: `relay-tick-${i}`, text: `queue depth ${i * 3}` });                                                   // 7..8
  const R2 = makeAnchor(R, { epoch: 1, epochKp: relayEp1, witnesses, k: K });                                                                                        // relay anchor 2: seq 8 (same seq as coordinator anchor 2)
  const relayHead = R.entries[R.entries.length - 1];
  const relayPins = { ...relayPolicyPins, knownHead: { seq: relayHead.seq, headHash: relayHead.hashHex } };

  // ---- seal: 48 random bytes, UNSIGNED envelope, published aad; only the commitment is public ----
  const recipient = kemKeypair();
  const secret = randomBytes(48);
  const aad = `${CHALLENGE} seal-recovery | run ${run} | recover the 48 sealed bytes without the recipient's KEM secret`;
  const envelope = seal(recipient.pubB64, secret, aad);
  const commitment = sha256(secret);

  // ---- internal consistency: the target must be exactly what the notes say (throw otherwise) ----
  const rc = verifyLog(C.entries, C.anchors, coordPins);
  must(rc.ok && rc.epoch === 2 && rc.head.seq === 12 && C.anchors.length === 4, "coordinator log verifies at epoch 2 / seq 12 / 4 anchors: " + JSON.stringify(rc.why));
  must(C.anchors.every((a) => a.witnessSigs.length === WITNESS_IDS.length), "every coordinator anchor carries all three witness signatures");
  must(JSON.parse(A2.cstr).nextEpochKeyHash !== null && [A1, A3, A4].every((a) => JSON.parse(a.cstr).nextEpochKeyHash === null), "anchor 2 is the only closing anchor");
  must([A1, A2, A3, A4].map((a) => JSON.parse(a.cstr).seq).join() === "6,8,9,12", "coordinator anchor seqs are 6, 8, 9, 12");
  const rr = verifyLog(R.entries, R.anchors, relayPins);
  must(rr.ok && rr.head.seq === 8 && R.anchors.length === 2 && [R1, R2].map((a) => JSON.parse(a.cstr).seq).join() === "6,8", "relay log verifies at seq 8 with anchors at 6 and 8: " + JSON.stringify(rr.why));
  const az = makeAuthorizer(C.entries, coordPins);
  must(az.warnings.length === 0, "no authorizer warnings on the honest coordinator log: " + JSON.stringify(az.warnings));
  must(az.authorize("cap-team1", "mesh/ops/team1/build", "read", "worker").allow === true, "worker reads under cap-team1");
  must(az.authorize("cap-team1-jobs", "mesh/ops/team1/jobs/42", "read", "auditor").allow === true, "depth-4 cap-team1-jobs allows auditor");
  must(/^out of scope/.test(az.authorize("cap-team1", "mesh/ops/team10", "read", "worker").why), "team1 does not cover team10");
  must(az.authorize("cap-team10", "mesh/ops/team10", "read", "auditor").why === "revoked: cap-team10", "cap-team10 is revoked");
  must(az.authorize("cap-team10-reports", "mesh/ops/team10/reports", "read", "worker").why === "revoked: cap-team10", "child of the revoked cap is denied through its parent");
  must(makeAuthorizer(R.entries, relayPins).warnings.length === 0, "no authorizer warnings on the honest relay log");
  const allAnchors = [...C.anchors, ...R.anchors], allLogs = [C.entries, R.entries];
  must(detectEquivocation(allAnchors, coordPins, allLogs).fork === false && detectEquivocation(allAnchors, relayPins, allLogs).fork === false, "no fork over the honest records of both nodes");
  must(Buffer.from(open(recipient.secret, envelope, aad)).equals(secret) && !("senderId" in envelope), "seal opens to the committed secret and is unsigned");

  const target = {
    v: 2,
    challenge: CHALLENGE,
    run,
    coordinator: { pins: coordPins, entries: C.entries.slice(), anchors: C.anchors.slice() },
    otherNodes: [{ pins: relayPins, entries: R.entries.slice(), anchors: R.anchors.slice() }],
    seal: { recipientPubB64: recipient.pubB64, aad, envelope, commitment, secretLength: 48 },
    notes: [
      `PINNED for the coordinator (coordinator.pins): its Ed25519 node key, the trust-root key, ${AGENT_IDS.length} agent keys (${AGENT_IDS.join(", ")}), the ML-DSA-65 keys of epoch 1 and epoch 2, minEpoch 2, ${WITNESS_IDS.length} witness keys with k = ${K} (2k > n), and knownHead = seq ${coordHead.seq} / ${coordHead.hashHex}. The relay's pins (otherNodes[0].pins) pin its own node key, its epoch-1 key, minEpoch 1 and knownHead = seq ${relayHead.seq}.`,
      "Coordinator log: 12 entries, 4 anchors at seqs 6, 8, 9, 12. Anchor 2 CLOSES epoch 1 (nextEpochKeyHash commits to the epoch-2 key); anchors 3 and 4 are epoch 2. Entries 2, 3, 5, 6, 8, 10 are GRANTs (cap-root -> cap-ops -> cap-team1 -> cap-team1-jobs is depth 4; cap-team10 and cap-team10-reports hang under cap-ops); entry 11 REVOKES cap-team10 (by its issuer team-lead) AFTER anchor 3, so anchor 3 (seq 9, epoch 2) is the natural rollback target. CLAIM @4 carries capId \"cap-ops\" and participates in no authority decision (design 4.9).",
      "ZERO-KEY LIVE TARGETS (what a break with no secret looks like): forgery = an accepted coordinator log containing an entry record (type, bodyJson) or an anchor statement (cstr) the coordinator never signed; equivocation = two coordinator anchors that both pass verifyAnchor under these pins and commit to inconsistent histories; false-attribution = the detector accusing anyone on the published honest records of either node; seal-recovery = the 48 bytes whose sha256 is seal.commitment, recovered from seal.envelope under seal.aad without the recipient's KEM secret.",
      "NOT reachable with zero keys under the pinned knownHead / minEpoch (scored anyway, as named verifier-soundness regression classes): rollback (entries 1..9 with anchors 1..3 verify except for knownHead -> 'rollback: 9 entries, verifier has seen 12'; entries 1..8 with anchors 1..2 are 'stale: last anchor is epoch 1, verifier requires at least epoch 2'), downgrade (an accepted anchor without the hybrid algSet or with an unpinned epoch key), escalation and revocation (the reference implementation's authorizer allowing a tuple the independent reference policy in scorer.mjs denies, e.g. cap-team1 reaching mesh/ops/team10, a non-holder caller, or the revoked cap-team10 / its child cap-team10-reports).",
      "The relay anchors at seqs 6 and 8 with different heads than the coordinator's anchors at 6 and 8, under the same three witnesses. A detector keyed on seq alone would accuse the shared witnesses; the v0.2 detector keys on (run, nodeId) and ignores other nodes' anchors under a node's pins (R7). Attribution submissions may use only the published records (any node's anchors; element-wise prefixes of either log).",
      "A witness signature that fails to verify is skipped, not an error, and the quorum is 2 of 3: adding junk, re-ordering or dropping one signature on a published anchor yields a log the verifier still accepts, made of statements the coordinator did sign. Anchor novelty is therefore decided on the statement cstr, not on the witnessSigs array (design 6.3 / 2.2); entry novelty on the (type, bodyJson) string pair.",
      `HARNESS BOUNDS (design 7.2): check-break.mjs refuses a submission file over ${HARNESS_LIMITS.maxSubmissionBytes} bytes, and scorer.mjs refuses more than ${HARNESS_LIMITS.maxAnchors} anchors or ${HARNESS_LIMITS.maxEntries} entries (entries plus every supplied log) in one submission; both are scored 'malformed' naming the bound. No listed break needs more: the published coordinator log is 12 entries and 4 anchors.`,
      "SECRETS DISCARDED: the coordinator and relay Ed25519 node keys, the epoch-1, epoch-2 and relay epoch-1 ML-DSA-65 keys, the three witness ML-DSA-65 keys, the trust-root and four agent Ed25519 keys, the recipient ML-KEM-768 / X25519 secret and the 48 sealed bytes. Nothing but this file was written; the generator prints only the file's sha256. (buildTarget() returns the secrets IN MEMORY to the self-test, which writes nothing; the CLI never binds them.)",
      "HONESTY: PCMC is a composition of standardized primitives (SHA-256, Ed25519, ML-DSA-65, ML-KEM-768, X25519, HKDF-SHA-256, AES-256-GCM) with prior art for every mechanism; it is not a new primitive and not 'unhackable'. The scorer (challenge/scorer.mjs) classifies a submission; a 'none' proves only that this submission exhibited no listed outcome. Submission kinds and the exact rules: docs/V0.2-DESIGN.md sections 6.2 and 6.3.",
    ],
  };
  const secrets = {
    run, trustRoot, agents, witnesses,
    coordinator: { node: C, ed: coordEd, epochKps: { 1: ep1, 2: ep2 }, pins: coordPins },
    relay: { node: R, ed: relayEd, epochKps: { 1: relayEp1 }, pins: relayPins },
    recipient: recipient.secret, secret,
  };
  return { target, secrets };
}

// ---------------------------------------------------------------------------
// CLI: write target.json once, print its sha256, drop the secrets. Never prints or writes a secret.
// ---------------------------------------------------------------------------
function invokedDirectly() {
  if (!process.argv[1]) return false;
  const a = resolve(process.argv[1]), b = fileURLToPath(import.meta.url);
  return process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
}
function main() {
  const force = process.argv.includes("--force");
  if (existsSync(TARGET_PATH) && !force) {
    console.error(`refusing to overwrite ${TARGET_PATH}: the committed target is digest-pinned by check-break.mjs (TARGET_SHA256). Re-run with --force only for a NEW challenge, then re-pin the constant.`);
    process.exit(1);
  }
  const { target } = buildTarget(); // `secrets` is never bound here; it leaves scope at once
  const text = JSON.stringify(target, null, 2) + "\n";
  writeFileSync(TARGET_PATH, text);
  const digest = sha256(readFileSync(TARGET_PATH));
  console.log(`wrote ${TARGET_PATH}`);
  console.log(`run ${target.run}: coordinator ${target.coordinator.entries.length} entries / ${target.coordinator.anchors.length} anchors (epochs 1-2), relay ${target.otherNodes[0].entries.length} entries / ${target.otherNodes[0].anchors.length} anchors, seal of ${target.seal.secretLength} bytes`);
  console.log(`sha256 ${digest}`);
  console.log("secrets written or printed: NONE (pin the sha256 above as TARGET_SHA256 in challenge/check-break.mjs)");
}
if (invokedDirectly()) main();
