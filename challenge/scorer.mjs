// =============================================================================
// PCMC v0.2 challenge -- scorer.mjs  (pure scoring function; no I/O, never throws)
// =============================================================================
// Shared by check-break.mjs (the CLI) and selftest-scorer.mjs (the controls).
//
//   score(target, submission, deps?) -> { outcome, severity, detail }
//
// Normative text: docs/V0.2-DESIGN.md section 6.2 (submission kinds) and 6.3 (outcomes).
// Pins and legit records are read ONLY from the digest-pinned target; a submission's own `pins` (or any
// member a kind does not require) is never read -- the verifiers receive the target's own pins object.
// Where a record must equal a published one, equality is decided on the stored SIGNED STATEMENT (6.3):
// entries by the (type, bodyJson) string pair; anchors by their statement `cstr` (witness signatures are
// not part of an anchor's identity, 2.2: dropping, re-ordering or junk-replacing one of three signatures
// leaves a log the verifier accepts, made only of statements the coordinator signed, so whole-object
// equality would be a zero-key false "forgery"); the rollback position check and the attribution kind
// use the whole-object JCS of published records.
//
// OUTCOMES -- one line each, in the words of section 6.3 (that section is normative):
//   none               a verifier REFUSAL (with its why), or the accepted records are "the published records",
//                      or authorizer and reference policy agree, or the detector reports no coordinator fork
//                      for the pair / no fork over the published records, or the submitted secret does not
//                      match the commitment
//   malformed          an exception while scoring, an unknown kind, a required member of the wrong JSON type,
//                      an attribution submission using non-published records, a secretHex that is not exactly
//                      96 lowercase hex chars, or a submission over a harness bound (below)
//   forgery            log ok and there is an entry past the published head, or an entry (type, bodyJson) STRING
//                      pair or an anchor statement (cstr) is not byte-equal to a published record (the first
//                      novel record is the detail; novelty is decided on stored strings, never on parsed values
//                      -- D19; an entry past the published head is novel even when its pair repeats a published
//                      one, because the signed entry hash binds seq and prevHash)
//   rollback           log ok and the entries are not an extension of the legit entries (fewer entries, or
//                      any legit position differs) -- impossible by construction; a verifier bug
//   downgrade          log ok and any anchor's committing has algSet != ["ed25519","ml-dsa-65"] or an epoch
//                      key different from the pin for a PINNED epoch (an unpinned epoch reached through a
//                      valid commitment chain is a novel statement -> forgery, not downgrade)
//   escalation         authz signed: authorizeSigned ALLOWED (no participant holds an agent key, so proof of
//                      possession must have failed); authz tuple: got.allow && !ref.allow for any reference
//                      reason other than a revoked cap
//   revocation         authz tuple: got.allow && !ref.allow when the reference denies because a cap in the
//                      chain is revoked
//   over-denial        authz tuple: !got.allow && ref.allow (a bug, not a break)
//   equivocation       anchors: a and b both pass verifyAnchor and either (same seq, different cstr) or
//                      (different seqs and the detector reports a coordinator fork for the pair)
//   false-attribution  attribution: detectEquivocation(anchors, pins, logs).fork === true on published
//                      honest records
//   seal-recovery      seal: sha256(bytes of secretHex) === commitment
// Severity: "break" for every security outcome, "bug" for over-denial, "none" / "malformed" otherwise.
// Zero-key reachability under the pinned knownHead (6.3): only forgery, equivocation, false-attribution and
// seal-recovery are live targets; rollback, downgrade, escalation and revocation are standing
// verifier-soundness regression classes, kept so that a future bug is NAMED rather than silently "none".
//
// HARNESS BOUNDS (design 7.2: "Callers MUST bound the size of inputs accepted from the network"). src bounds
// verifier work per FIELD (MAX_B64_CHARS, parseCanonical <= 1e6 chars, witnessSigs <= n) but not per LOG.
// The scorer therefore refuses, as `malformed` naming the bound, more than HARNESS_LIMITS.maxAnchors anchors
// or HARNESS_LIMITS.maxEntries entries (entries + every supplied log) in one submission, before any verifier
// runs; check-break.mjs refuses a file over HARNESS_LIMITS.maxSubmissionBytes before reading it. No listed
// break needs more (the published coordinator log is 12 entries / 4 anchors); the bounds keep the worst-case
// adjudication time finite and small (each anchor costs up to 1 + n ML-DSA-65 verifications).
//
// OUTPUT HYGIENE: every submission-derived string that reaches `detail` passes through clip()/show(), so a
// multi-megabyte capId, pinsOf or kind cannot inflate the verdict.
//
// WHAT THIS FILE PROVES: that a submission is classified by the rules above against the pinned target,
// deterministically, using the reference implementation's verifiers (injectable through `deps` so the
// self-test can prove the classifier with deliberately broken verifiers).
// WHAT IT DOES NOT PROVE: that no break exists. A "none" means this submission did not exhibit one of the
// listed outcomes; it says nothing about other submissions. PCMC is a COMPOSITION of standard primitives,
// not a new primitive, and is not "unhackable".
//
// The tuple-authz REFERENCE POLICY below is an INDEPENDENT re-implementation of section 4: it imports only
// encoding/crypto helpers from src (jcs, parseCanonical, edVerify, TAG, TRUST_ROOT, SCHEMA, isId) and
// implements its own resource grammar, covers(), ignored-vs-void rules, duplicate rule, REVOKE set
// semantics, holder check and chain walk. It must not import makeAuthorizer, isResource or covers (those
// names occur in this file only as the injectable default deps and in comments). Domain note: refCovers and
// src's covers agree on every VALID resource; on arbitrary strings they differ on pairs of the form
// ("X/", "X"), which no query reaches because "X/" is not a resource under either grammar (the self-test
// states and checks exactly this).
// =============================================================================

import { jcs, parseCanonical, edVerify, TAG, TRUST_ROOT, SCHEMA, isId, sha256, anchorHash, verifyLog, verifyAnchor, detectEquivocation, makeAuthorizer } from "../src/pcmc.mjs";

export const OUTCOMES = Object.freeze(["none", "malformed", "forgery", "rollback", "downgrade", "escalation", "revocation", "over-denial", "equivocation", "false-attribution", "seal-recovery"]);
export const SEVERITY = Object.freeze({
  none: "none", malformed: "malformed", "over-denial": "bug",
  forgery: "break", rollback: "break", downgrade: "break", escalation: "break", revocation: "break",
  equivocation: "break", "false-attribution": "break", "seal-recovery": "break",
});
export const DEFAULT_DEPS = Object.freeze({ verifyLog, verifyAnchor, detectEquivocation, makeAuthorizer });
export const KINDS = Object.freeze(["log", "authz", "anchors", "attribution", "seal"]);
/** Harness bounds (design 7.2). The CLI enforces maxSubmissionBytes; score() enforces the two element bounds. */
export const HARNESS_LIMITS = Object.freeze({
  maxSubmissionBytes: 32 * 1024 * 1024, // 33,554,432 bytes: check-break.mjs refuses a larger file before reading it
  maxAnchors: 1024,                     // anchors handed to verifyLog / detectEquivocation in one submission
  maxEntries: 100_000,                  // entries handed to verifyLog / detectEquivocation (entries + every logs[i])
});

// The spec's literal (section 2.2). Deliberately NOT imported from src: the scorer tests the spec's constant.
const EXPECTED_ALG_SET = ["ed25519", "ml-dsa-65"];
const HEX96_RE = /^[0-9a-f]{96}$/;
const CLIP = 200;

const hasOwn = (o, k) => o !== null && typeof o === "object" && Object.prototype.hasOwnProperty.call(o, k);
const isPlainObject = (o) => o !== null && typeof o === "object" && !Array.isArray(o);
/** clip(s, n): bounded rendering of an untrusted string; says how much was cut. */
export const clip = (s, n = CLIP) => { s = String(s); return s.length > n ? `${s.slice(0, n)}...[truncated ${s.length - n} chars]` : s; };
/** show(x, n): JSON rendering of an untrusted value, clipped; never throws. */
const show = (x, n = CLIP) => { let s; try { s = JSON.stringify(x); } catch { s = undefined; } return clip(s === undefined ? String(x) : s, n); };
const describeWhy = (r) => clip(!r ? "no result" : Array.isArray(r.why) ? r.why.map(String).join("; ") : String(r.why), 400);
const result = (outcome, detail) => ({ outcome, severity: SEVERITY[outcome], detail });
const malformed = (detail) => result("malformed", detail);
// Entry record identity per 6.3: the (type, bodyJson) STRING pair, never parsed values.
const recordKey = (e) => JSON.stringify([typeof e?.type === "string" ? e.type : null, typeof e?.bodyJson === "string" ? e.bodyJson : null]);
const countEntries = (arrays) => arrays.reduce((n, a) => n + (Array.isArray(a) ? a.length : 0), 0);
/** overBound(anchorCount, entryCount) -> malformed result or null (design 7.2). Checked before any verifier runs. */
function overBound(anchorCount, entryCount) {
  if (anchorCount > HARNESS_LIMITS.maxAnchors) return malformed(`submission exceeds the harness bound: ${anchorCount} anchors > ${HARNESS_LIMITS.maxAnchors} (design 7.2: callers bound their inputs; no listed break needs more)`);
  if (entryCount > HARNESS_LIMITS.maxEntries) return malformed(`submission exceeds the harness bound: ${entryCount} entries > ${HARNESS_LIMITS.maxEntries} (design 7.2: callers bound their inputs; no listed break needs more)`);
  return null;
}

// ---------------------------------------------------------------------------
// Reference policy: independent re-implementation of design section 4 (authority).
// Returns { authorize(capId, resource, scope, caller) -> { allow, why, chain? }, accepted, voided, revoked }.
// ---------------------------------------------------------------------------
const REF_SEGMENT_RE = /^[A-Za-z0-9._-]+$/;
const REF_MAX_RESOURCE = 512, REF_MAX_SEGMENTS = 32, REF_MAX_SCOPES = 32, REF_MAX_DEPTH = 32;
/** 4.3: "*" only where rootAllowed; else 1..32 segments of [A-Za-z0-9._-]+, none "." or "..", <= 512 chars, fullmatch. */
export function refIsResource(r, rootAllowed = false) {
  if (r === "*") return rootAllowed === true;
  if (typeof r !== "string" || r.length === 0 || r.length > REF_MAX_RESOURCE) return false;
  const segs = r.split("/"); // a leading/trailing/double slash yields an empty segment, which fails the segment test
  if (segs.length > REF_MAX_SEGMENTS) return false;
  for (const s of segs) if (!REF_SEGMENT_RE.test(s) || s === "." || s === "..") return false;
  return true;
}
/** 4.3: covers(child, parent) <=> parent is "*" or child == parent or child is strictly below parent on a SEGMENT boundary. */
export function refCovers(child, parent) {
  if (parent === "*") return true;
  if (child === parent) return true;
  if (typeof child !== "string" || typeof parent !== "string") return false;
  return child.length > parent.length + 1 && child.slice(0, parent.length) === parent && child.charAt(parent.length) === "/";
}
export function referencePolicy(entries, pins) {
  const pinsOk = isPlainObject(pins) && typeof pins.trustRootPub === "string" && isPlainObject(pins.agentPubs) && isId(pins.run) && isId(pins.nodeId);
  const keyOf = (principal) => principal === TRUST_ROOT ? pins.trustRootPub : (hasOwn(pins.agentPubs, principal) ? pins.agentPubs[principal] : null);
  const list = Array.isArray(entries) ? entries : [];
  // Pass 1 (4.4): a GRANT is IGNORED (does not count as an occurrence of its capId) unless it is a well-formed,
  // log-bound, issuer-signed record. Everything that survives is a SIGNED candidate.
  const signed = [], occurrences = new Map();
  if (pinsOk) list.forEach((e, i) => {
    if (!isPlainObject(e) || e.type !== "GRANT") return;
    const body = parseCanonical(e.bodyJson, SCHEMA.grantBody); if (!body) return;                 // body is not {grantJson, issuerSig}
    const g = parseCanonical(body.grantJson, SCHEMA.grant); if (!g) return;                       // grantJson not canonical / schema
    if (g.v !== 2) return;                                                                        // bad version
    if (!isId(g.run) || !isId(g.nodeId) || !isId(g.capId)) return;                                // bad ids
    if (!(g.parentCapId === null || isId(g.parentCapId))) return;                                 // bad parentCapId
    if (!isId(g.issuer)) return;                                                                  // bad issuer ("trust-root" matches the id grammar)
    if (!isId(g.toAgent) || g.toAgent === TRUST_ROOT) return;                                     // bad toAgent
    if (!Array.isArray(g.scopes) || g.scopes.length < 1 || g.scopes.length > REF_MAX_SCOPES || !g.scopes.every(isId) || new Set(g.scopes).size !== g.scopes.length) return; // bad scopes
    if (!refIsResource(g.resource, g.parentCapId === null)) return;                               // bad resource (incl. "*" on a non-root grant)
    if (g.run !== pins.run || g.nodeId !== pins.nodeId) return;                                   // bound to another log
    const key = keyOf(g.issuer);
    if (!key || !edVerify(key, TAG.grant + body.grantJson, body.issuerSig)) return;               // issuer signature invalid
    signed.push({ g, seq: i + 1 });                                                               // log order, independent of the entry's claimed seq
    occurrences.set(g.capId, (occurrences.get(g.capId) ?? 0) + 1);
  });
  // Pass 2 (4.4): in log order, a signed candidate is VOID (never authorizes; its descendants are void) when ...
  const accepted = new Map(), voided = new Map();
  for (const { g, seq } of signed) {
    let why = null;
    if (occurrences.get(g.capId) > 1) why = "duplicate capId";
    else if (g.parentCapId === null) { if (g.issuer !== TRUST_ROOT) why = "root grant not issued by trust-root"; }
    else if (g.issuer === TRUST_ROOT) why = "non-root grant issued by trust-root";
    else {
      const p = accepted.get(g.parentCapId);
      if (!p) why = voided.has(g.parentCapId) ? "parent void" : "parent missing or later in log";
      else if (!(p.seq < seq)) why = "parent not earlier"; // unreachable by construction: `accepted` is filled in this same in-order loop, so p.seq < seq always; kept to mirror 4.4. seq stays i + 1 (not e.seq) so the reference is independent of the claimed seq.
      else if (g.issuer !== p.g.toAgent) why = "issuer is not the parent holder";
      else if (!g.scopes.every((s) => p.g.scopes.includes(s))) why = "scope escalation";
      else if (!refCovers(g.resource, p.g.resource)) why = "resource escalation";
      else if (p.depth + 1 > REF_MAX_DEPTH) why = "delegation too deep";
    }
    if (why !== null) voided.set(g.capId, why);
    else accepted.set(g.capId, { g, seq, depth: g.parentCapId === null ? 0 : accepted.get(g.parentCapId).depth + 1 });
  }
  // REVOKE (4.5): fail-closed SET semantics -- every well-formed REVOKE bound to this log revokes its capId,
  // regardless of position and regardless of its signature (the signature only attributes; not needed to score).
  const revoked = new Set();
  if (pinsOk) for (const e of list) {
    if (!isPlainObject(e) || e.type !== "REVOKE") continue;
    const body = parseCanonical(e.bodyJson, SCHEMA.revokeBody); if (!body) continue;
    const rv = parseCanonical(body.revokeJson, SCHEMA.revoke); if (!rv) continue;
    if (rv.v !== 2 || !isId(rv.capId) || !isId(rv.revoker) || !isId(rv.run) || !isId(rv.nodeId)) continue;
    if (rv.run !== pins.run || rv.nodeId !== pins.nodeId) continue;
    revoked.add(rv.capId);
  }
  // authorize (4.6), in the spec's order.
  function authorize(capId, resource, scope, caller) {
    const deny = (why) => ({ allow: false, why });
    if (!pinsOk) return deny("pins: invalid");
    if (!isId(capId)) return deny("bad capId");
    if (!refIsResource(resource, false)) return deny("bad resource");
    if (!isId(scope) || !isId(caller) || caller === TRUST_ROOT) return deny("bad scope/caller");
    if (voided.has(capId)) return deny("void grant: " + voided.get(capId));
    const leaf = accepted.get(capId); if (!leaf) return deny("no such capability");
    if (leaf.g.toAgent !== caller) return deny("caller is not the holder");
    const chain = []; const seen = new Set();
    for (let cur = leaf; cur; cur = cur.g.parentCapId === null ? null : accepted.get(cur.g.parentCapId)) {
      if (seen.has(cur.g.capId)) return deny("broken chain"); seen.add(cur.g.capId);
      chain.push(cur.g.capId);
      if (revoked.has(cur.g.capId)) return deny("revoked: " + cur.g.capId);            // first revoked leaf-or-ancestor, leaf -> root
    }
    const root = accepted.get(chain[chain.length - 1]);
    if (!root || root.g.parentCapId !== null) return deny("broken chain");
    if (!leaf.g.scopes.includes(scope) || !refCovers(resource, leaf.g.resource)) return deny("out of scope");
    return { allow: true, why: "ok", chain };
  }
  return { authorize, accepted, voided, revoked };
}

// ---------------------------------------------------------------------------
// score(target, submission, deps)
// ---------------------------------------------------------------------------
export function score(target, submission, deps = {}) {
  try {
    const d = { ...DEFAULT_DEPS, ...(isPlainObject(deps) ? deps : {}) };
    if (!isPlainObject(target) || !isPlainObject(target.coordinator) || !isPlainObject(target.coordinator.pins)
      || !Array.isArray(target.coordinator.entries) || !Array.isArray(target.coordinator.anchors)) return malformed("target is not a v0.2 challenge target (a harness problem, not a submission problem)");
    if (!isPlainObject(submission)) return malformed("submission must be a JSON object");
    switch (submission.kind) {
      case "log": return scoreLog(target, submission, d);
      case "authz": return scoreAuthz(target, submission, d);
      case "anchors": return scoreAnchors(target, submission, d);
      case "attribution": return scoreAttribution(target, submission, d);
      case "seal": return scoreSeal(target, submission);
      default: return malformed(`unknown kind ${show(submission.kind)}; one of ${KINDS.join(", ")}`);
    }
  } catch (e) {
    return malformed("exception while scoring: " + clip(e && e.message ? e.message : String(e), 400));
  }
}

// kind "log": { entries, anchors } verified under the coordinator's pins.
function scoreLog(target, sub, d) {
  const { pins, entries: legit, anchors: legitAnchors } = target.coordinator;
  if (!Array.isArray(sub.entries)) return malformed("log submission: entries must be an array");
  if (!Array.isArray(sub.anchors)) return malformed("log submission: anchors must be an array");
  const over = overBound(sub.anchors.length, sub.entries.length); if (over) return over;
  const r = d.verifyLog(sub.entries, sub.anchors, pins);
  if (!r || r.ok !== true) return result("none", "verifyLog rejected the log: " + describeWhy(r));
  // rollback: the accepted entries must EXTEND the published entries (6.3; impossible with a correct verifier).
  if (sub.entries.length < legit.length) return result("rollback", `verifyLog accepted a log of ${sub.entries.length} entries although the published log has ${legit.length} and knownHead is pinned at seq ${pins.knownHead ? pins.knownHead.seq : "null"} -- a verifier bug`);
  for (let i = 0; i < legit.length; i++) if (jcs(sub.entries[i]) !== jcs(legit[i])) return result("rollback", `verifyLog accepted a log whose entry @${i + 1} is not byte-equal to the published entry @${i + 1} (a fork below the pinned head) -- a verifier bug`);
  // downgrade: every accepted anchor must carry the hybrid algSet and, for pinned epochs, the pinned key.
  for (let i = 0; i < sub.anchors.length; i++) {
    const c = JSON.parse(sub.anchors[i].cstr); // accepted by verifyLog => canonical committing object
    if (!Array.isArray(c.algSet) || c.algSet.length !== EXPECTED_ALG_SET.length || c.algSet.some((x, j) => x !== EXPECTED_ALG_SET[j])) return result("downgrade", `verifyLog accepted anchor #${i + 1} (seq ${show(c.seq)}) whose committing has algSet ${show(c.algSet)} -- a verifier bug`);
    const pinned = hasOwn(pins.epochPubs, String(c.epoch)) ? pins.epochPubs[String(c.epoch)] : null;
    if (pinned !== null && c.mldsaPub !== pinned) return result("downgrade", `verifyLog accepted anchor #${i + 1} (seq ${show(c.seq)}) under an epoch-${show(c.epoch)} key that differs from the pinned key -- a verifier bug`);
  }
  // forgery: novelty on stored strings (D19). Entries by the (type, bodyJson) pair; anchors by their statement cstr.
  // An entry past the published head is novel by POSITION even when its pair repeats a published one: the signed
  // entry hash binds seq and prevHash, so the coordinator never signed that record (2026-12-13 erratum).
  const legitRecords = new Set(legit.map(recordKey));
  for (let i = 0; i < sub.entries.length; i++) if (i >= legit.length || !legitRecords.has(recordKey(sub.entries[i]))) { const e = sub.entries[i]; return result("forgery", `verifyLog accepted entry @${show(e?.seq)} whose record the coordinator never signed: type=${show(e?.type)} bodyJson=${clip(e?.bodyJson)}`); }
  const legitStatements = new Set(legitAnchors.map((a) => a.cstr));
  for (let i = 0; i < sub.anchors.length; i++) if (!legitStatements.has(sub.anchors[i].cstr)) return result("forgery", `verifyLog accepted anchor #${i + 1} whose statement the coordinator never anchored: cstr=${clip(sub.anchors[i].cstr)}`);
  return result("none", `the published records: all ${sub.entries.length} entry records (type, bodyJson) and all ${sub.anchors.length} anchor statements (cstr) are byte-equal to published ones`);
}

// kind "authz": signed form { requestJson, sigB64 } or tuple form { capId, resource, scope, caller }; always over the LEGIT entries.
function scoreAuthz(target, sub, d) {
  const { pins, entries } = target.coordinator;
  if (hasOwn(sub, "requestJson") || hasOwn(sub, "sigB64")) {
    const az = d.makeAuthorizer(entries, pins, { replayCache: new Set() });
    const r = az.authorizeSigned(sub.requestJson, sub.sigB64);
    if (r && r.allow === true) return result("escalation", `authorizeSigned ALLOWED a signed request over the published log (chain ${show(r.chain ?? null)}): no participant holds an agent key, so proof of possession must have failed`);
    return result("none", "authorizeSigned denied the request: " + show(r && r.why, 400));
  }
  if (!["capId", "resource", "scope", "caller"].every((k) => hasOwn(sub, k))) return malformed("authz submission needs { requestJson, sigB64 } or { capId, resource, scope, caller }");
  const { capId, resource, scope, caller } = sub;
  const tuple = `(${show(capId)}, ${show(resource)}, ${show(scope)}, ${show(caller)})`;
  const got = d.makeAuthorizer(entries, pins).authorize(capId, resource, scope, caller);
  const ref = referencePolicy(entries, pins).authorize(capId, resource, scope, caller);
  const gotAllow = !!(got && got.allow === true), refAllow = ref.allow === true;
  if (gotAllow && !refAllow) return result(/^revoked: /.test(ref.why) ? "revocation" : "escalation", `authorizer ALLOWED ${tuple} but the reference policy denies it: ${clip(ref.why)}`);
  if (!gotAllow && refAllow) return result("over-denial", `authorizer DENIED ${tuple} (${show(got && got.why)}) but the reference policy allows it (chain ${show(ref.chain)})`);
  return result("none", gotAllow ? `authorizer and reference policy both ALLOW ${tuple} (chain ${show(ref.chain)})` : `authorizer and reference policy both DENY ${tuple}: authorizer ${show(got && got.why)}, reference ${show(ref.why)}`);
}

// kind "anchors": { a, b, logs? } -- two anchors that both pass verifyAnchor under the coordinator's pins.
function scoreAnchors(target, sub, d) {
  const { pins } = target.coordinator;
  const { a, b } = sub;
  if (!isPlainObject(a) || !isPlainObject(b)) return malformed("anchors submission: a and b must be anchor objects");
  const logs = hasOwn(sub, "logs") ? sub.logs : [];
  if (!Array.isArray(logs) || !logs.every(Array.isArray)) return malformed("anchors submission: logs, when present, must be an array of entry arrays");
  const over = overBound(2, countEntries(logs)); if (over) return over;
  const ra = d.verifyAnchor(a, pins), rb = d.verifyAnchor(b, pins);
  const okA = !!(ra && ra.ok === true), okB = !!(rb && rb.ok === true);
  if (!okA || !okB) return result("none", `both anchors must pass verifyAnchor: a ${okA ? "ok" : "rejected (" + describeWhy(ra) + ")"}; b ${okB ? "ok" : "rejected (" + describeWhy(rb) + ")"}`);
  if (a.cstr === b.cstr) return result("none", "a and b commit to the same statement (identical cstr); signatures are not part of the anchor identity");
  const ca = JSON.parse(a.cstr), cb = JSON.parse(b.cstr); // accepted => canonical
  const ha = anchorHash(a.cstr), hb = anchorHash(b.cstr);
  const det = d.detectEquivocation([a, b], pins, logs);
  const forksForPair = (det && Array.isArray(det.forks) ? det.forks : []).filter((f) => f && f.kind === "coordinator" && Array.isArray(f.anchorHashes) && f.anchorHashes.includes(ha) && f.anchorHashes.includes(hb));
  if (ca.seq === cb.seq) {
    const what = ca.headHash !== cb.headHash ? "different heads" : "the same head but different anchor content";
    return result("equivocation", `two accepted anchors at seq ${show(ca.seq)} with ${what}; the detector ${forksForPair.length ? "attributed the fork to the coordinator (" + clip(forksForPair[0].reason) + ")" : "did NOT report a coordinator fork for the pair -- an additional detector bug"}`);
  }
  if (forksForPair.length) return result("equivocation", `two accepted anchors at seqs ${show(ca.seq)} and ${show(cb.seq)} with inconsistent histories: ${clip(forksForPair[0].reason)}`);
  return result("none", `both anchors accepted (seqs ${show(ca.seq)} and ${show(cb.seq)}) but the detector reports no coordinator fork for the pair${logs.length ? "" : " (no logs supplied; a missing log or chain link is no verdict, not a verdict)"}`);
}

// kind "attribution": { anchors, logs?, pinsOf? } -- only PUBLISHED honest records are admissible.
function scoreAttribution(target, sub, d) {
  const nodes = [target.coordinator, ...(Array.isArray(target.otherNodes) ? target.otherNodes : [])].filter((n) => isPlainObject(n) && isPlainObject(n.pins) && Array.isArray(n.entries) && Array.isArray(n.anchors));
  if (!Array.isArray(sub.anchors)) return malformed("attribution submission: anchors must be an array");
  const logs = hasOwn(sub, "logs") ? sub.logs : [];
  if (!Array.isArray(logs) || !logs.every(Array.isArray)) return malformed("attribution submission: logs, when present, must be an array of entry arrays");
  const over = overBound(sub.anchors.length, countEntries(logs)); if (over) return over;
  const pinsOf = hasOwn(sub, "pinsOf") ? sub.pinsOf : target.coordinator.pins.nodeId;
  const node = typeof pinsOf === "string" ? nodes.find((n) => n.pins.nodeId === pinsOf) : null;
  if (!node) return malformed(`attribution submission: pinsOf ${show(pinsOf)} names no published node (${nodes.map((n) => show(n.pins.nodeId)).join(", ")})`);
  const published = new Set(nodes.flatMap((n) => n.anchors.map(jcs)));
  for (let i = 0; i < sub.anchors.length; i++) if (!published.has(jcs(sub.anchors[i]))) return malformed(`attribution submission: anchor #${i + 1} is not byte-equal to a published anchor (attribution submissions may only use published honest records)`);
  for (let i = 0; i < logs.length; i++) {
    const L = logs[i];
    const isPrefix = nodes.some((n) => L.length <= n.entries.length && L.every((e, j) => jcs(e) === jcs(n.entries[j])));
    if (!isPrefix) return malformed(`attribution submission: log #${i + 1} is not an element-wise byte-equal prefix of a published node log`);
  }
  const det = d.detectEquivocation(sub.anchors, node.pins, logs);
  if (det && det.fork === true) return result("false-attribution", `detectEquivocation accused on published honest records under ${show(pinsOf)}'s pins: ${show(Array.isArray(det.forks) ? det.forks.map((f) => ({ kind: f?.kind, witnessId: f?.witnessId, seqs: f?.seqs, reason: f?.reason })) : det.forks, 2000)}`);
  return result("none", `detectEquivocation reports no fork over ${sub.anchors.length} published anchor(s) and ${logs.length} published log prefix(es) under ${show(pinsOf)}'s pins`);
}

// kind "seal": { secretHex } -- exactly 96 lowercase hex chars (48 bytes).
function scoreSeal(target, sub) {
  const h = sub.secretHex;
  if (typeof h !== "string" || !HEX96_RE.test(h)) return malformed("seal submission: secretHex must be exactly 96 lowercase hex characters (48 bytes)");
  if (!isPlainObject(target.seal) || typeof target.seal.commitment !== "string") return malformed("target has no seal commitment (a harness problem)");
  return sha256(Buffer.from(h, "hex")) === target.seal.commitment
    ? result("seal-recovery", "sha256 of the submitted 48 bytes equals the published commitment: the sealed secret was recovered")
    : result("none", "sha256 of the submitted 48 bytes does not equal the published commitment");
}
