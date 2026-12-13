// =============================================================================
// PCMC v0.2 — Proof-Carrying Mesh Coordination  (reference implementation)
// =============================================================================
// A COMPOSITION of standardized, already-cryptanalysed primitives — NOT a new
// primitive:
//   * SHA-256 hash chain over RFC 8785 (JCS) canonical bytes   tamper-evident ordering
//   * Ed25519 per-entry and per-hop signatures                 cheap authenticity
//   * ML-DSA-65 / FIPS-204 witness-cosigned anchors             post-quantum non-repudiation
// v0.2 answers three AI-assistant reviews of v0.1 plus a three-lens design review of the
// v0.2 draft (docs/V0.2-DESIGN.md): stored canonical bytes everywhere a signature is checked,
// closed schemas, strict base64, raw key bytes, domain-separation tags, an anchor chain with
// KERI-style rotation commitments (the epoch e -> e+1 transition is pinned to the anchor that
// carries the commitment), a monotone epoch floor + known head for freshness, STATEFUL witnesses
// with catch-up and idempotent re-signing, quorum intersection (2k > n), log-bound key-signed
// delegation hops, segment-safe resources, caller binding with replay protection.
//
// Honest scope: tamper-evident + equivocation-detecting + attributable + compromise-bounded within the
// stated model (docs/V0.2-DESIGN.md §7). NOT "unhackable". Every mechanism has prior art (KERI,
// C2SP/Agent Record witnesses, PQ-Agentic, UCAN/biscuit). Verifiers never throw on hostile
// input: they return { ok:false, why } / { allow:false, why }. Builders may throw.
// =============================================================================

import { createHash, generateKeyPairSync, sign as _edSign, verify as _edVerify, createPublicKey, createPrivateKey, randomBytes } from "node:crypto";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

export const VERSION = 2;
export const ALG_SET = ["ed25519", "ml-dsa-65"];
export const TYPES = ["CLAIM", "GRANT", "REVOKE"];
export const TRUST_ROOT = "trust-root";
export const LIMITS = { maxDepth: 32, maxSegments: 32, maxResource: 512, maxScopes: 32, maxId: 64 };
export const LEN = { edPub: 32, edSig: 64, mldsaPub: 1952, mldsaSig: 3309 };

// Domain-separation tags. Every signed or hashed byte string starts with one (design §1.4; the seal tags live in seal.mjs).
export const TAG = Object.freeze({
  entry: "PCMC/v2/entry|", entrySig: "PCMC/v2/entry-sig|",
  anchorHash: "PCMC/v2/anchor|", anchorEd: "PCMC/v2/anchor-ed|", anchorNode: "PCMC/v2/anchor-node|", anchorWitness: "PCMC/v2/anchor-witness|",
  nextEpochKey: "PCMC/v2/next-epoch-key|",
  grant: "PCMC/v2/grant|", revoke: "PCMC/v2/revoke|", authz: "PCMC/v2/authz-request|",
});
// Closed schemas: an object is accepted only with EXACTLY these members (design §1.5).
export const SCHEMA = Object.freeze({
  entry: ["v", "seq", "run", "node", "type", "bodyJson", "prevHash", "hashHex", "edSig"],
  committing: ["v", "algSet", "run", "nodeId", "edPub", "mldsaPub", "epoch", "seq", "headHash", "prevAnchorHash", "nextEpochKeyHash"],
  anchor: ["cstr", "nodeEdSig", "nodeMldsaSig", "witnessSigs"],
  witnessSig: ["id", "sigB64"],
  pins: ["v", "run", "nodeId", "nodeEdPub", "trustRootPub", "agentPubs", "epochPubs", "minEpoch", "witnessPubs", "k", "knownHead"],
  knownHead: ["seq", "headHash"],
  grantBody: ["grantJson", "issuerSig"],
  grant: ["v", "run", "nodeId", "capId", "parentCapId", "issuer", "toAgent", "resource", "scopes"],
  revokeBody: ["revokeJson", "revokerSig"],
  revoke: ["v", "run", "nodeId", "capId", "revoker"],
  authz: ["v", "run", "nodeId", "capId", "resource", "scope", "caller", "nonce", "headSeq", "headHash"],
  cosignRequest: ["cstr", "nodeEdSig", "nodeMldsaSig"],
});

// ---------- encoding helpers ----------
const enc = new TextEncoder();
export const utf8 = (s) => enc.encode(s);
export const sha256 = (s) => createHash("sha256").update(typeof s === "string" ? utf8(s) : s).digest("hex");
export const b64 = (u8) => Buffer.from(u8).toString("base64");
export const MAX_B64_CHARS = 1 << 24; // 16 Mi characters (~12 MiB decoded): bounds every verifier's work on one field
/**
 * Strict base64: standard alphabet, length % 4 == 0, '=' only as 1-2 trailing pad chars, canonical
 * (re-encoding reproduces the input, so non-zero pad bits are rejected), at most MAX_B64_CHARS.
 * Linear scan, no regex (a regex over megabytes of input can overflow the engine's stack).
 * Returns Uint8Array or null.
 */
export function ub64Strict(s) {
  if (typeof s !== "string" || s.length === 0 || s.length > MAX_B64_CHARS || s.length % 4 !== 0) return null;
  const n = s.length;
  let pad = 0;
  for (let i = 0; i < n; i++) {
    const c = s.charCodeAt(i);
    if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 43 || c === 47) { if (pad) return null; continue; }
    if (c === 61 && i >= n - 2) { pad++; continue; }
    return null;
  }
  const buf = Buffer.from(s, "base64");
  return buf.toString("base64") === s ? new Uint8Array(buf) : null;
}
const isB64Len = (s, n) => { const u = ub64Strict(s); return !!u && u.length === n; };
export const ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
export const isId = (s) => typeof s === "string" && ID_RE.test(s);
const HEX64_RE = /^[0-9a-f]{64}$/;
export const isHex64 = (s) => typeof s === "string" && HEX64_RE.test(s);
export const isInt = (n) => Number.isInteger(n) && n >= 1 && n <= Number.MAX_SAFE_INTEGER;
/** Safe rendering of an untrusted value inside a refusal string (never stringifies nested data). */
const describe = (v) => (typeof v === "number" || typeof v === "boolean" || v === null) ? String(v) : typeof v === "string" ? JSON.stringify(v.length > 32 ? v.slice(0, 32) + "…" : v) : Array.isArray(v) ? "array" : typeof v;
const seqOf = (e) => (e && isInt(e.seq)) ? e.seq : "?";
const hasOwn = (o, k) => o !== null && typeof o === "object" && Object.prototype.hasOwnProperty.call(o, k);
const isPlainObject = (o) => o !== null && typeof o === "object" && !Array.isArray(o);
const hasExactKeys = (o, keys) => isPlainObject(o) && Object.keys(o).length === keys.length && keys.every((k) => hasOwn(o, k));

/**
 * RFC 8785 (JCS) canonical JSON. Throws on non-JSON values and on strings (member names or values)
 * that are not well-formed Unicode: a lone surrogate has no UTF-8 form, so two implementations could
 * never agree on its bytes (RFC 8785 §3.2.2.2 note; spec §1.1, §6.6).
 */
const jcsStr = (s) => { if (!s.isWellFormed()) throw new TypeError("JCS: lone surrogate"); return JSON.stringify(s); };
export function jcs(v) {
  if (typeof v === "string") return jcsStr(v);
  if (v === null || typeof v === "boolean") return JSON.stringify(v);
  if (typeof v === "number") { if (!Number.isFinite(v)) throw new TypeError("JCS: non-finite number"); return JSON.stringify(v); }
  if (Array.isArray(v)) return "[" + v.map((x) => { if (x === undefined) throw new TypeError("JCS: undefined element"); return jcs(x); }).join(",") + "]";
  if (typeof v === "object") {
    const proto = Object.getPrototypeOf(v); // plain objects only: a Date, Map, Set, Buffer or class instance has no JSON form and used to serialize as "{}" (spec-vs-code audit; spec §1.1)
    if (proto !== Object.prototype && proto !== null) throw new TypeError("JCS: non-plain object");
    const keys = Object.keys(v).filter((k) => v[k] !== undefined).sort(); // default sort = UTF-16 code units (RFC 8785 §3.2.3)
    return "{" + keys.map((k) => jcsStr(k) + ":" + jcs(v[k])).join(",") + "}";
  }
  throw new TypeError("JCS: unsupported type " + typeof v);
}
/**
 * parseCanonical(s, keys?) -> object | null. Accepts only a JSON text that is a plain object, is
 * byte-for-byte its own JCS (so duplicate members, 1.0, NaN, big ints, whitespace and lone
 * surrogates are rejected), and — when `keys` is given — has exactly those members.
 */
export function parseCanonical(s, keys = null) {
  if (typeof s !== "string" || s.length > 1_000_000) return null;
  let o; try { o = JSON.parse(s); } catch { return null; }
  if (!isPlainObject(o)) return null;
  if (keys && !hasExactKeys(o, keys)) return null;
  try { if (jcs(o) !== s) return null; } catch { return null; }
  return o;
}

// ---------- resources: segment paths; "*" = root wildcard (trust-root GRANT only) ----------
const SEG = "[A-Za-z0-9._-]+";
const RES_RE = new RegExp(`^${SEG}(?:/${SEG})*$`);
export function isResource(r, { allowWildcard = false } = {}) {
  if (r === "*") return allowWildcard;
  if (typeof r !== "string" || r.length > LIMITS.maxResource || !RES_RE.test(r)) return false;
  const segs = r.split("/");
  return segs.length <= LIMITS.maxSegments && segs.every((s) => s !== "." && s !== "..");
}
/** covers(child, parent): child is parent itself or strictly below it (segment boundary). */
export const covers = (child, parent) => parent === "*" || child === parent || child.startsWith(parent + "/");

// ---------- Ed25519 public-key validation ----------
// Cofactored Ed25519 verification ([8]S·B = [8]R + [8]k·A) accepts the all-zero signature for ~1/4 of
// all messages when the PUBLIC KEY A is a small-order point: a principal pinned to such a key can be
// "impersonated" by anyone with no secret at all (red-team L9-F1). Every Ed25519 public key PCMC
// accepts (pins, committing objects, agent keys, injected node keys) must therefore decode per RFC 8032
// §5.1.3 (canonical y, on the curve) and must NOT have order dividing 8. Results are memoized.
const ED_P = (1n << 255n) - 19n;
const edMod = (a) => { const r = a % ED_P; return r < 0n ? r + ED_P : r; };
function edPow(b, e) { let r = 1n; b = edMod(b); while (e > 0n) { if (e & 1n) r = (r * b) % ED_P; b = (b * b) % ED_P; e >>= 1n; } return r; }
const ED_D = edMod(-121665n * edPow(121666n, ED_P - 2n));
const ED_SQRT_M1 = edPow(2n, (ED_P - 1n) / 4n);
function edDecode(bytes) { // -> { x, y } | null  (RFC 8032 §5.1.3)
  let y = 0n; for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(bytes[i]);
  const sign = (y >> 255n) & 1n; y &= (1n << 255n) - 1n;
  if (y >= ED_P) return null; // non-canonical
  const y2 = (y * y) % ED_P, u = edMod(y2 - 1n), v = edMod(ED_D * y2 + 1n);
  const v3 = ((v * v) % ED_P) * v % ED_P, v7 = ((v3 * v3) % ED_P) * v % ED_P;
  let x = ((u * v3) % ED_P) * edPow((u * v7) % ED_P, (ED_P - 5n) / 8n) % ED_P;
  const vx2 = ((v * x) % ED_P) * x % ED_P;
  if (vx2 === edMod(-u)) x = (x * ED_SQRT_M1) % ED_P; else if (vx2 !== u) return null; // not on the curve
  if (x === 0n && sign === 1n) return null;
  if ((x & 1n) !== sign) x = edMod(-x);
  return { x, y };
}
function edSmallOrder({ x, y }) { // 8·P == identity ?  (extended coordinates, a = -1, dbl-2008-hwcd)
  let X = x, Y = y, Z = 1n;
  for (let i = 0; i < 3; i++) {
    const A = (X * X) % ED_P, B = (Y * Y) % ED_P, C = (2n * Z * Z) % ED_P, Dn = edMod(-A);
    const E = edMod((X + Y) * (X + Y) - A - B), G = edMod(Dn + B), F = edMod(G - C), H = edMod(Dn - B);
    X = (E * F) % ED_P; Y = (G * H) % ED_P; Z = (F * G) % ED_P;
  }
  return X === 0n && Y === Z;
}
const edPubCache = new Map();
/** isEdPub(s): strict base64 of a 32-byte canonical Ed25519 public key that is NOT of small order. */
export function isEdPub(s) {
  const u = ub64Strict(s);
  if (!u || u.length !== LEN.edPub) return false;
  const hit = edPubCache.get(s); if (hit !== undefined) return hit;
  const pt = edDecode(u);
  const ok = pt !== null && !edSmallOrder(pt);
  if (edPubCache.size >= 4096) edPubCache.delete(edPubCache.keys().next().value);
  edPubCache.set(s, ok);
  return ok;
}

// ---------- primitives (verify NEVER throws) ----------
const ED_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const ED_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
/** Ed25519 keypair. `seed` (32 bytes, RFC 8032 private key) makes it deterministic: test vectors only. pubB64 = RAW 32-byte public key. */
export function edKeypair(seed) {
  let privateKey;
  if (seed !== undefined) {
    if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new TypeError("ed25519 seed must be 32 bytes");
    privateKey = createPrivateKey({ key: Buffer.concat([ED_PKCS8_PREFIX, Buffer.from(seed)]), format: "der", type: "pkcs8" });
  } else privateKey = generateKeyPairSync("ed25519").privateKey;
  const der = createPublicKey(privateKey).export({ type: "spki", format: "der" });
  return { priv: privateKey, pubB64: der.subarray(der.length - LEN.edPub).toString("base64") };
}
export const edSign = (priv, msgStr) => _edSign(null, Buffer.from(utf8(msgStr)), priv).toString("base64");
export function edVerify(pubB64, msgStr, sigB64) {
  try {
    if (!isEdPub(pubB64)) return false;
    const pub = ub64Strict(pubB64), sig = ub64Strict(sigB64);
    if (!sig || sig.length !== LEN.edSig) return false;
    const key = createPublicKey({ key: Buffer.concat([ED_SPKI_PREFIX, Buffer.from(pub)]), format: "der", type: "spki" });
    return _edVerify(null, Buffer.from(utf8(msgStr)), key, Buffer.from(sig));
  } catch { return false; }
}
export function mldsaKeypair(seed) {
  const { publicKey, secretKey } = ml_dsa65.keygen(seed);
  return { pubB64: b64(publicKey), sk: secretKey };
}
/** FIPS-204 ML-DSA-65, pure mode, empty context (domain separation comes from the TAG prefix). Hedged by default. */
export const mldsaSign = (sk, msgStr, { deterministic = false } = {}) => b64(ml_dsa65.sign(utf8(msgStr), sk, deterministic ? { extraEntropy: false } : {}));
export function mldsaVerify(pubB64, msgStr, sigB64) {
  try {
    const pub = ub64Strict(pubB64), sig = ub64Strict(sigB64);
    if (!pub || pub.length !== LEN.mldsaPub || !sig || sig.length !== LEN.mldsaSig) return false;
    return ml_dsa65.verify(sig, utf8(msgStr), pub);
  } catch { return false; }
}
/** Erase a secret key buffer (best-effort in a GC'd runtime — design §7). */
export function eraseKey(kp) { if (kp && kp.sk) { kp.sk.fill(0); kp.sk = null; } }
/** Rotation commitment: lowercase hex sha256( utf8("PCMC/v2/next-epoch-key|") || raw 1952-byte ML-DSA-65 public key ). */
export function nextEpochKeyHash(mldsaPubB64) {
  const raw = ub64Strict(mldsaPubB64);
  if (!raw || raw.length !== LEN.mldsaPub) throw new TypeError("bad ML-DSA-65 public key");
  return createHash("sha256").update(utf8(TAG.nextEpochKey)).update(raw).digest("hex");
}

// ---------- entries ----------
export const genesisEntry = (run, nodeId) => `GENESIS::${run}::${nodeId}`;
export const entryPreimage = (run, nodeId, prevHash, seq, type, bodyJson) => `${TAG.entry}${run}|${nodeId}|${prevHash}|${seq}|${type}|${bodyJson}`;
export const parseBody = (e) => (e && typeof e.bodyJson === "string") ? parseCanonical(e.bodyJson) : null;

// Verify a contiguous slice of entries chained from (prevHash, startSeq). Shared by verifier, witnesses, detector.
function verifyEntrySlice(slice, { run, nodeId, edPub, prevHash, startSeq }) {
  let prev = prevHash, seq = startSeq;
  for (const e of slice) {
    if (!hasExactKeys(e, SCHEMA.entry)) return { ok: false, why: `entry @${seq} schema` };
    if (e.v !== VERSION) return { ok: false, why: `entry @${seq} bad version` };
    if (e.seq !== seq) return { ok: false, why: `entry seq ${describe(e.seq)} expected ${seq}` };
    if (e.run !== run || e.node !== nodeId) return { ok: false, why: `entry @${seq} run/node mismatch` };
    if (!TYPES.includes(e.type)) return { ok: false, why: `entry @${seq} bad type` };
    if (e.prevHash !== prev) return { ok: false, why: `chain break @${seq} (prevHash)` };
    if (!parseCanonical(e.bodyJson)) return { ok: false, why: `entry @${seq} bodyJson not canonical JSON object` };
    if (!isHex64(e.hashHex) || sha256(entryPreimage(run, nodeId, prev, seq, e.type, e.bodyJson)) !== e.hashHex) return { ok: false, why: `chain break @${seq} (hash)` };
    if (!edVerify(edPub, TAG.entrySig + e.hashHex, e.edSig)) return { ok: false, why: `ed sig bad @${seq}` };
    prev = e.hashHex; seq++;
  }
  return { ok: true, head: prev, nextSeq: seq };
}

/**
 * makeNode(nodeId, run, { pins?, ed? }) -> { nodeId, run, ed, entries, anchors, append }
 * A hash-chained, Ed25519-per-entry log of TYPED records; bodyJson holds the canonical bytes.
 * With `pins`, append() enforces the node append policy (design §4.8): a GRANT or REVOKE that the
 * authorizer would ignore, void or leave unattributed is refused instead of being appended.
 * `ed` (an edKeypair()) injects the node key: test vectors and key-compromise experiments only.
 */
export function makeNode(nodeId, run, { pins = null, ed = null } = {}) {
  if (!isId(nodeId) || !isId(run)) throw new TypeError("nodeId/run must match " + ID_RE);
  if (ed !== null && !(ed && ed.priv && isEdPub(ed.pubB64))) throw new TypeError("ed must be an edKeypair()");
  if (pins !== null) { // the append policy (§4.8) evaluates GRANT/REVOKE under these pins: they must be valid and for THIS log,
    const p = verifyPins(pins);   // otherwise the authorizer emits no warnings and the policy would be silently vacuous (test-suite F04 / A25a)
    if (!p.ok) throw new TypeError("makeNode: " + p.why);
    if (pins.run !== run || pins.nodeId !== nodeId) throw new TypeError("makeNode: pins are for another (run, nodeId)");
  }
  ed = ed ?? edKeypair();
  const entries = [], anchors = [];
  function append(type, body) {
    if (!TYPES.includes(type)) throw new TypeError("bad type");
    if (!isPlainObject(body)) throw new TypeError("body must be an object");
    const bodyJson = jcs(body);
    const seq = entries.length + 1;
    if (pins && type !== "CLAIM") {
      const az = makeAuthorizer([...entries, { v: VERSION, seq, run, node: nodeId, type, bodyJson }], pins);
      const mine = az.warnings.filter((w) => w.includes(`@${seq}`));
      if (mine.length) throw new Error("append policy: " + mine[0]);
    }
    const prevHash = entries.length ? entries[entries.length - 1].hashHex : genesisEntry(run, nodeId);
    const hashHex = sha256(entryPreimage(run, nodeId, prevHash, seq, type, bodyJson));
    const e = { v: VERSION, seq, run, node: nodeId, type, bodyJson, prevHash, hashHex, edSig: edSign(ed.priv, TAG.entrySig + hashHex) };
    entries.push(e);
    return e;
  }
  return { nodeId, run, ed, entries, anchors, append };
}

// ---------- anchors ----------
export const genesisAnchor = (run, nodeId) => `GENESIS-ANCHOR::${run}::${nodeId}`;
export const anchorHash = (cstr) => sha256(TAG.anchorHash + cstr);
export const witnessSign = (kp, cstr, opts = {}) => mldsaSign(kp.sk, TAG.anchorWitness + cstr, opts);

export function buildCommitting({ run, nodeId, edPub, mldsaPub, epoch, seq, headHash, prevAnchorHash, nextEpochKeyHash = null }) {
  return { v: VERSION, algSet: [...ALG_SET], run, nodeId, edPub, mldsaPub, epoch, seq, headHash, prevAnchorHash, nextEpochKeyHash };
}
/** validateCommitting(cstr) -> { c } | { why }. Canonical bytes, closed schema, strict field types. */
export function validateCommitting(cstr) {
  const c = parseCanonical(cstr, SCHEMA.committing);
  if (!c) return { why: "committing not canonical / schema" };
  if (c.v !== VERSION) return { why: "bad version" };
  if (!Array.isArray(c.algSet) || c.algSet.length !== 2 || c.algSet[0] !== ALG_SET[0] || c.algSet[1] !== ALG_SET[1]) return { why: "algset downgrade" };
  if (!isId(c.run) || !isId(c.nodeId)) return { why: "bad run/nodeId" };
  if (!isEdPub(c.edPub)) return { why: "bad edPub" };
  if (!isB64Len(c.mldsaPub, LEN.mldsaPub)) return { why: "bad mldsaPub" };
  if (!isInt(c.epoch) || !isInt(c.seq)) return { why: "epoch/seq not strict ints" };
  if (!isHex64(c.headHash)) return { why: "bad headHash" };
  if (!(isHex64(c.prevAnchorHash) || c.prevAnchorHash === genesisAnchor(c.run, c.nodeId))) return { why: "bad prevAnchorHash" };
  if (!(c.nextEpochKeyHash === null || isHex64(c.nextEpochKeyHash))) return { why: "bad nextEpochKeyHash" };
  return { c };
}

/**
 * Epoch rules shared by verifyLog and witnesses (design §2.6). state = { epoch, key, pending }.
 * Same epoch: key unchanged and the epoch not yet closed; a non-null nextEpochKeyHash CLOSES the
 * epoch (rotation commitment). Next epoch: only right after a closing anchor, with the committed key.
 */
function stepEpoch(state, c, pinnedKey) {
  // Keys this log has already used: verifyLog AND witnesses track all of them in state.seen (a witness
  // persists them as usedKeys), so a commitment to, or a transition onto, any key the log ever used is
  // refused by both (design §2.6; red-team L1-04 / L5-W4 and test-suite R18: "rotating" to a key already
  // used voids the erasure bound, and a witness must not lend its signature to an anchor every verifier rejects).
  const used = state.seen ? [...state.seen] : [state.key];
  const commitsToUsed = (keys) => c.nextEpochKeyHash !== null && keys.some((k) => nextEpochKeyHash(k) === c.nextEpochKeyHash);
  if (c.epoch === state.epoch) {
    if (state.pending !== null) return { why: `epoch ${state.epoch} is closed by a rotation commitment; expected epoch ${state.epoch + 1}` };
    if (c.mldsaPub !== state.key) return { why: "epoch key mismatch" };
    if (commitsToUsed(used)) return { why: "rotation commitment to a key this log already used" };
    return { key: state.key, next: { ...state, pending: c.nextEpochKeyHash } };
  }
  if (c.epoch === state.epoch + 1) {
    if (state.pending === null) return { why: `epoch ${c.epoch} started without a rotation commitment` };
    if (nextEpochKeyHash(c.mldsaPub) !== state.pending) return { why: `epoch ${c.epoch} key does not match the rotation commitment` };
    if (pinnedKey && pinnedKey !== c.mldsaPub) return { why: `epoch ${c.epoch} key does not match pin` };
    if (used.includes(c.mldsaPub)) return { why: `epoch ${c.epoch} key reuse` };
    if (commitsToUsed([...used, c.mldsaPub])) return { why: "rotation commitment to a key this log already used" };
    const next = { epoch: c.epoch, key: c.mldsaPub, pending: c.nextEpochKeyHash };
    if (state.seen) next.seen = new Set([...state.seen, c.mldsaPub]);
    return { key: c.mldsaPub, next };
  }
  return { why: `epoch ${c.epoch} after epoch ${state.epoch} (skipped or decreased)` };
}

/**
 * A STATEFUL witness (design §3). Its signature means: "this anchor extends — in entries AND in the
 * anchor chain — the last anchor I cosigned for (run,nodeId), under the epoch rules." Features:
 * catch-up (intermediate node-signed anchors may be supplied), idempotent re-signing of any anchor
 * it already cosigned, first sight requires the FULL history from genesis (trust-on-first-use for
 * the node keys unless trustOrigin() pinned them), state export/import for persistence (persist()
 * hook runs before a signature is returned). A witness that LOST its state fails closed: it can
 * only re-join through a full history it re-verifies.
 * `tofu` (trust on first use) is OFF by default (design §3.2): a (run,nodeId) the witness has never seen
 * is refused unless trustOrigin() configured its keys — otherwise anyone who knows the public (run,nodeId)
 * strings can squat them at the witness with their own keys before the honest node arrives
 * (red-team L5-W1 / L10-F1). Deployments MUST configure origins; `{ tofu: true }` is for tests only.
 * `forget(run, nodeId)` is the operator's eviction (e.g. after a confirmed squat or fork).
 */
export function makeWitness(id, { persist = null, seed, deterministic = false, tofu = false } = {}) {
  if (!isId(id)) throw new TypeError("witness id");
  const kp = mldsaKeypair(seed);
  const signOpts = { deterministic };
  const state = new Map();   // "run|nodeId" -> { edPub, lastSeq, lastHead, lastAnchorHash, epoch, key, pending, usedKeys[], cosigned[] }
  const trusted = new Map(); // "run|nodeId" -> { edPub, epoch1Pub }
  const refuse = (why) => ({ ok: false, why });
  function trustOrigin(run, nodeId, { edPub, epoch1Pub }) {
    if (!isId(run) || !isId(nodeId) || !isEdPub(edPub) || !isB64Len(epoch1Pub, LEN.mldsaPub)) throw new TypeError("trustOrigin: run, nodeId, edPub (Ed25519) and epoch1Pub (ML-DSA-65) required");
    trusted.set(`${run}|${nodeId}`, { edPub, epoch1Pub });
  }
  function forget(run, nodeId) { const had = state.delete(`${run}|${nodeId}`); if (had && persist) persist(exportState()); return had; }
  function exportState() { return Object.fromEntries([...state].map(([k, v]) => [k, { ...v, usedKeys: [...v.usedKeys], cosigned: [...v.cosigned] }])); }
  function importState(o) {
    if (!isPlainObject(o)) throw new TypeError("witness state must be an object");
    for (const [k, v] of Object.entries(o)) {
      if (!isPlainObject(v) || !isEdPub(v.edPub) || !isInt(v.lastSeq) || !isHex64(v.lastHead) || !isHex64(v.lastAnchorHash) || !isInt(v.epoch) || !isB64Len(v.key, LEN.mldsaPub) || !(v.pending === null || isHex64(v.pending)) || !Array.isArray(v.cosigned)) throw new TypeError("bad witness state entry");
      if (!Array.isArray(v.usedKeys) || v.usedKeys.length > v.epoch || !v.usedKeys.every((x) => isB64Len(x, LEN.mldsaPub)) || !v.usedKeys.includes(v.key)) throw new TypeError("bad witness state entry (usedKeys)");
      state.set(k, { edPub: v.edPub, lastSeq: v.lastSeq, lastHead: v.lastHead, lastAnchorHash: v.lastAnchorHash, epoch: v.epoch, key: v.key, pending: v.pending, usedKeys: [...new Set(v.usedKeys)], cosigned: v.cosigned.filter(isHex64) });
    }
  }
  function status(run, nodeId) { const st = state.get(`${run}|${nodeId}`); return st ? { lastSeq: st.lastSeq, lastAnchorHash: st.lastAnchorHash, epoch: st.epoch } : null; }
  const nodeSigsOk = (cstr, edPub, mldsaPub, edSig, mSig) => edVerify(edPub, TAG.anchorEd + cstr, edSig) && mldsaVerify(mldsaPub, TAG.anchorNode + cstr, mSig);
  function cosign(req, deltaEntries, deltaAnchors = []) {
    if (!hasExactKeys(req, SCHEMA.cosignRequest)) return refuse("bad request");
    const cv = validateCommitting(req.cstr); if (cv.why) return refuse(cv.why); const c = cv.c;
    const key = `${c.run}|${c.nodeId}`, st = state.get(key), h = anchorHash(req.cstr);
    if (st && st.cosigned.includes(h)) { // idempotent re-sign of an anchor already attested
      if (!nodeSigsOk(req.cstr, c.edPub, c.mldsaPub, req.nodeEdSig, req.nodeMldsaSig)) return refuse("node sigs bad");
      return { ok: true, id, sigB64: witnessSign(kp, req.cstr, signOpts), repeated: true };
    }
    if (!Array.isArray(deltaEntries) || !Array.isArray(deltaAnchors)) return refuse("bad deltas");
    let edPub, es, prevHead, startSeq, chainHash;
    if (!st) { // first sight: full history from genesis; node keys from trustOrigin (or TOFU when enabled)
      const t = trusted.get(key);
      if (!t && !tofu) return refuse("no configured trust for this (run, nodeId): trustOrigin() first");
      edPub = t?.edPub ?? c.edPub;
      if (edPub !== c.edPub) return refuse("node key does not match configured trust");
      if (deltaEntries.length !== c.seq) return refuse("first sight requires the full entry history from genesis");
      const firstC = deltaAnchors.length ? validateCommitting(deltaAnchors[0]?.cstr).c : c;
      if (!firstC) return refuse("bad history anchor");
      const epoch1 = t?.epoch1Pub ?? firstC.mldsaPub;
      es = { epoch: 1, key: epoch1, pending: null, seen: new Set([epoch1]) };
      prevHead = genesisEntry(c.run, c.nodeId); startSeq = 1; chainHash = genesisAnchor(c.run, c.nodeId);
    } else {
      if (c.edPub !== st.edPub) return refuse("node key changed");
      if (!(c.seq > st.lastSeq)) return refuse("seq does not advance");
      if (deltaEntries.length !== c.seq - st.lastSeq) return refuse("delta entries must span my last head to the new head");
      edPub = st.edPub; es = { epoch: st.epoch, key: st.key, pending: st.pending, seen: new Set(st.usedKeys) };
      prevHead = st.lastHead; startSeq = st.lastSeq + 1; chainHash = st.lastAnchorHash;
    }
    const r = verifyEntrySlice(deltaEntries, { run: c.run, nodeId: c.nodeId, edPub, prevHash: prevHead, startSeq });
    if (!r.ok) return refuse("delta chain: " + r.why);
    if (r.head !== c.headHash) return refuse("delta chain does not end at headHash");
    let prevSeq = startSeq - 1;
    const walk = (cstr, edSig, mSig, cc, isFinal) => {
      if (cc.run !== c.run || cc.nodeId !== c.nodeId) return "anchor run/nodeId mismatch";
      if (cc.edPub !== edPub) return "anchor node key mismatch";
      if (cc.prevAnchorHash !== chainHash) return isFinal ? "does not chain from my last cosigned anchor (supply the intermediate anchors)" : "history anchor chain break";
      if (!(cc.seq > prevSeq) || (!isFinal && cc.seq >= c.seq)) return "anchor seq out of order";
      if (deltaEntries[cc.seq - startSeq]?.hashHex !== cc.headHash) return "anchor not bound to the entries";
      const step = stepEpoch(es, cc, null); if (step.why) return step.why;
      if (!nodeSigsOk(cstr, cc.edPub, step.key, edSig, mSig)) return "node sigs bad";
      es = step.next; prevSeq = cc.seq; chainHash = anchorHash(cstr); return null;
    };
    for (const a of deltaAnchors) {
      if (!hasExactKeys(a, SCHEMA.anchor)) return refuse("bad history anchor");
      const v = validateCommitting(a.cstr); if (v.why) return refuse("history anchor: " + v.why);
      const why = walk(a.cstr, a.nodeEdSig, a.nodeMldsaSig, v.c, false); if (why) return refuse("history anchor: " + why);
    }
    const why = walk(req.cstr, req.nodeEdSig, req.nodeMldsaSig, c, true); if (why) return refuse(why);
    state.set(key, { edPub, lastSeq: c.seq, lastHead: c.headHash, lastAnchorHash: chainHash, epoch: es.epoch, key: es.key, pending: es.pending, usedKeys: [...es.seen], cosigned: [...(st?.cosigned ?? []), chainHash].slice(-256) });
    if (persist) persist(exportState());
    return { ok: true, id, sigB64: witnessSign(kp, req.cstr, signOpts) };
  }
  return { id, kp, pubB64: kp.pubB64, cosign, status, trustOrigin, forget, exportState, importState, state };
}

// Solicit witness signatures for an anchor request, supplying each witness the deltas it needs.
function solicit(node, req, witnesses) {
  const witnessSigs = [], refusals = [], seen = new Set();
  for (const w of witnesses) {
    // one solicitation per witness id: a repeated witness object would put two elements for one id on the anchor,
    // which verifiers count once and which can breach the m <= n bound (spec-vs-code audit; design §2.2, §3.3)
    if (seen.has(w.id)) { refusals.push(`${w.id}: duplicate witness id in the witness list`); continue; }
    seen.add(w.id);
    const s = w.status(node.run, node.nodeId);
    let deltaAnchors;
    if (!s) deltaAnchors = node.anchors.filter((a) => a.cstr !== req.cstr);
    else {
      const idx = node.anchors.findIndex((a) => anchorHash(a.cstr) === s.lastAnchorHash);
      if (idx < 0) { refusals.push(`${w.id}: witness is on a different anchor chain`); continue; }
      deltaAnchors = node.anchors.slice(idx + 1).filter((a) => a.cstr !== req.cstr);
    }
    const r = w.cosign(req, node.entries.slice(s ? s.lastSeq : 0, JSON.parse(req.cstr).seq), deltaAnchors);
    if (r.ok) witnessSigs.push({ id: w.id, sigB64: r.sigB64 }); else refusals.push(`${w.id}: ${r.why}`);
  }
  return { witnessSigs, refusals };
}
/**
 * makeAnchor(node, { epoch, epochKp, witnesses, k, rotateTo?, deterministic? }) -> anchor
 * Honest coordinator path. `rotateTo` (the NEXT epoch's keypair) closes this epoch with a rotation
 * commitment; the following anchor MUST use epoch+1 with that key. The anchor is recorded in
 * node.anchors BEFORE signatures are solicited (never abandon an anchor a witness may have signed);
 * if the quorum is not reached the error carries `.anchor` and retryAnchor() can complete it later.
 * `deterministic` selects FIPS-204 deterministic signing for the node ML-DSA signature (vectors only).
 */
export function makeAnchor(node, { epoch, epochKp, witnesses, k, rotateTo = null, deterministic = false }) {
  const head = node.entries[node.entries.length - 1];
  if (!head) throw new Error("empty log");
  const prev = node.anchors[node.anchors.length - 1] ?? null;
  if (prev && JSON.parse(prev.cstr).seq >= head.seq) throw new Error("no new entries since the last anchor");
  const committing = buildCommitting({
    run: node.run, nodeId: node.nodeId, edPub: node.ed.pubB64, mldsaPub: epochKp.pubB64, epoch, seq: head.seq, headHash: head.hashHex,
    prevAnchorHash: prev ? anchorHash(prev.cstr) : genesisAnchor(node.run, node.nodeId),
    nextEpochKeyHash: rotateTo ? nextEpochKeyHash(rotateTo.pubB64) : null,
  });
  const cstr = jcs(committing);
  const anchor = { cstr, nodeEdSig: edSign(node.ed.priv, TAG.anchorEd + cstr), nodeMldsaSig: mldsaSign(epochKp.sk, TAG.anchorNode + cstr, { deterministic }), witnessSigs: [] };
  node.anchors.push(anchor);
  const { witnessSigs, refusals } = solicit(node, { cstr, nodeEdSig: anchor.nodeEdSig, nodeMldsaSig: anchor.nodeMldsaSig }, witnesses);
  anchor.witnessSigs = witnessSigs;
  if (witnessSigs.length < k) { const err = new Error(`witness quorum not reached (${witnessSigs.length}/${k}): ${refusals.join("; ")}`); err.anchor = anchor; throw err; }
  return anchor;
}
/** retryAnchor(node, witnesses, k): re-solicit signatures for the last recorded anchor (idempotent on witnesses). */
export function retryAnchor(node, witnesses, k) {
  const anchor = node.anchors[node.anchors.length - 1];
  if (!anchor) throw new Error("no anchor to retry");
  const { witnessSigs, refusals } = solicit(node, { cstr: anchor.cstr, nodeEdSig: anchor.nodeEdSig, nodeMldsaSig: anchor.nodeMldsaSig }, witnesses);
  const byId = new Map(anchor.witnessSigs.map((w) => [w.id, w]));
  for (const w of witnessSigs) byId.set(w.id, w);
  anchor.witnessSigs = [...byId.values()];
  if (anchor.witnessSigs.length < k) throw new Error(`witness quorum not reached (${anchor.witnessSigs.length}/${k}): ${refusals.join("; ")}`);
  return anchor;
}

// ---------- verifiers ----------
export function verifyPins(pins) {
  const bad = (why) => ({ ok: false, why: "pins: " + why });
  if (!hasExactKeys(pins, SCHEMA.pins) || pins.v !== VERSION) return bad("schema/version");
  if (!isId(pins.run) || !isId(pins.nodeId)) return bad("bad run/nodeId");
  if (!isEdPub(pins.nodeEdPub)) return bad("bad nodeEdPub");
  if (!isEdPub(pins.trustRootPub)) return bad("bad trustRootPub");
  if (!isPlainObject(pins.agentPubs)) return bad("bad agentPubs");
  const aids = Object.keys(pins.agentPubs);
  if (!aids.every((a) => isId(a) && a !== TRUST_ROOT && isEdPub(pins.agentPubs[a]))) return bad("bad agentPubs");
  const avals = aids.map((a) => pins.agentPubs[a]);
  if (new Set(avals).size !== avals.length || avals.includes(pins.trustRootPub)) return bad("agent keys must be distinct and differ from the trust root");
  if (!isPlainObject(pins.epochPubs)) return bad("bad epochPubs");
  const eks = Object.keys(pins.epochPubs);
  if (eks.length < 1 || !eks.every((e, i) => e === String(i + 1) && isB64Len(pins.epochPubs[e], LEN.mldsaPub))) return bad('epochPubs keys must be exactly "1".."N" with 1952-byte keys');
  if (new Set(eks.map((e) => pins.epochPubs[e])).size !== eks.length) return bad("duplicate epoch keys");
  if (!isInt(pins.minEpoch)) return bad("bad minEpoch");
  if (!isPlainObject(pins.witnessPubs)) return bad("bad witnessPubs");
  const wids = Object.keys(pins.witnessPubs);
  if (wids.length < 1 || !wids.every((w) => isId(w) && isB64Len(pins.witnessPubs[w], LEN.mldsaPub))) return bad("bad witness ids/keys");
  const wvals = wids.map((w) => pins.witnessPubs[w]);
  if (new Set(wvals).size !== wids.length) return bad("duplicate witness keys");
  if (wvals.some((w) => eks.some((e) => pins.epochPubs[e] === w))) return bad("witness key equals an epoch key");
  if (!isInt(pins.k) || pins.k > wids.length) return bad("bad k");
  if (!(2 * pins.k > wids.length)) return bad(`quorum intersection violated (2k=${2 * pins.k} <= n=${wids.length})`);
  if (pins.knownHead !== null && !(hasExactKeys(pins.knownHead, SCHEMA.knownHead) && isInt(pins.knownHead.seq) && isHex64(pins.knownHead.headHash))) return bad("bad knownHead");
  return { ok: true };
}
/** ratchetPins(pins, verifyLogResult): the verifier's persisted state after accepting a log (design §2.4). */
export function ratchetPins(pins, res) {
  if (!res || !res.ok) return pins;
  return { ...pins, knownHead: { seq: res.head.seq, headHash: res.head.headHash }, minEpoch: Math.max(pins.minEpoch, res.epoch) };
}

/** Valid witness ids on an anchor: one element per pinned id counts (the FIRST; later duplicates are ignored, so each id costs at most one ML-DSA verify). */
function countWitnessSigs(anchor, pins) {
  const valid = new Set(), seen = new Set();
  for (const w of anchor.witnessSigs) {
    if (!hasExactKeys(w, SCHEMA.witnessSig) || !isId(w.id) || !hasOwn(pins.witnessPubs, w.id) || seen.has(w.id)) continue;
    seen.add(w.id);
    if (mldsaVerify(pins.witnessPubs[w.id], TAG.anchorWitness + anchor.cstr, w.sigB64)) valid.add(w.id);
  }
  return valid;
}
/**
 * verifyAnchor(anchor, pins) -> { ok, why? , c, seq, headHash, epoch, witnesses }
 * Standalone: the epoch key must be pinned and the chain is not checked. Inside verifyLog a
 * module-private context supplies the expected epoch key (pin or rotation commitment) and the
 * required prevAnchorHash; a third argument passed by anyone else is IGNORED and pins are always
 * verified (red-team L2-04: no caller can skip verifyPins or substitute an epoch key).
 */
const CTX = Symbol("pcmc.verifyLog.ctx");
export function verifyAnchor(anchor, pins, ctx = {}) {
  const bad = (why) => ({ ok: false, why });
  ctx = (isPlainObject(ctx) && ctx[CTX] === true) ? ctx : {};
  { const p = verifyPins(pins); if (!p.ok) return bad(p.why); }
  if (!hasExactKeys(anchor, SCHEMA.anchor) || typeof anchor.cstr !== "string") return bad("anchor schema");
  const cv = validateCommitting(anchor.cstr); if (cv.why) return bad(cv.why); const c = cv.c;
  if (c.run !== pins.run || c.nodeId !== pins.nodeId) return bad("anchor run/nodeId mismatch");
  if (c.edPub !== pins.nodeEdPub) return bad("node key mismatch");
  const expected = ctx.expectedMldsaPub ?? (hasOwn(pins.epochPubs, String(c.epoch)) ? pins.epochPubs[String(c.epoch)] : null);
  if (!expected) return bad(`epoch ${c.epoch} key not pinned`);
  if (c.mldsaPub !== expected) return bad("epoch key mismatch");
  if (ctx.prevAnchorHash !== undefined && c.prevAnchorHash !== ctx.prevAnchorHash) return bad("anchor chain break");
  if (!edVerify(pins.nodeEdPub, TAG.anchorEd + anchor.cstr, anchor.nodeEdSig)) return bad("ed sig bad");
  if (!mldsaVerify(expected, TAG.anchorNode + anchor.cstr, anchor.nodeMldsaSig)) return bad("mldsa sig bad");
  if (!Array.isArray(anchor.witnessSigs)) return bad("witnessSigs not an array");
  const n = Object.keys(pins.witnessPubs).length;
  if (anchor.witnessSigs.length > n) return bad(`too many witness signatures (${anchor.witnessSigs.length} > ${n})`); // bounds verifier work (red-team L2-01)
  const valid = countWitnessSigs(anchor, pins);
  if (valid.size < pins.k) return bad(`witness quorum ${valid.size}/${pins.k}`);
  return { ok: true, c, seq: c.seq, headHash: c.headHash, epoch: c.epoch, witnesses: [...valid] };
}

/**
 * verifyLog(entries, anchors, pins) -> { ok, why[], head, epoch, pendingRotation, lastAnchorHash }
 * Chain + signatures on every entry; every anchor; anchor chain from genesis; epoch rules (§2.6);
 * last epoch >= pins.minEpoch; tail coverage; knownHead freshness. Never throws.
 */
export function verifyLog(entries, anchors, pins) {
  const fail = (why) => ({ ok: false, why: [why] });
  const p = verifyPins(pins); if (!p.ok) return fail(p.why);
  if (!Array.isArray(entries) || entries.length < 1) return fail("no entries");
  if (!Array.isArray(anchors) || anchors.length < 1) return fail("no anchors");
  const r = verifyEntrySlice(entries, { run: pins.run, nodeId: pins.nodeId, edPub: pins.nodeEdPub, prevHash: genesisEntry(pins.run, pins.nodeId), startSeq: 1 });
  if (!r.ok) return fail(r.why);
  let state = { epoch: 1, key: pins.epochPubs["1"], pending: null, seen: new Set([pins.epochPubs["1"]]) };
  let prevAnchorHash = genesisAnchor(pins.run, pins.nodeId), prevSeq = 0;
  for (const a of anchors) {
    if (!hasExactKeys(a, SCHEMA.anchor)) return fail("anchor bad: anchor schema");
    const cv = validateCommitting(a.cstr); if (cv.why) return fail("anchor bad: " + cv.why);
    const c = cv.c;
    // binding before the epoch step: a foreign node's anchor is refused for being foreign, not for its epoch number
    if (c.run !== pins.run || c.nodeId !== pins.nodeId) return fail("anchor bad: anchor run/nodeId mismatch");
    const pinned = hasOwn(pins.epochPubs, String(c.epoch)) ? pins.epochPubs[String(c.epoch)] : null;
    const step = stepEpoch(state, c, pinned); if (step.why) return fail("anchor bad: " + step.why);
    const ra = verifyAnchor(a, pins, { [CTX]: true, expectedMldsaPub: step.key, prevAnchorHash });
    if (!ra.ok) return fail("anchor bad: " + ra.why);
    if (!(ra.seq > prevSeq)) return fail("anchor seq not rising");
    if (ra.seq > entries.length || entries[ra.seq - 1].hashHex !== ra.headHash) return fail(`anchor not bound to entry @${ra.seq}`);
    state = step.next; prevSeq = ra.seq; prevAnchorHash = anchorHash(a.cstr);
  }
  if (state.epoch < pins.minEpoch) return fail(`stale: last anchor is epoch ${state.epoch}, verifier requires at least epoch ${pins.minEpoch}`);
  if (prevSeq !== entries.length) return fail(`tail not PQ-anchored: ${entries.length - prevSeq} past last anchor`);
  if (pins.knownHead) {
    const kh = pins.knownHead;
    if (entries.length < kh.seq) return fail(`rollback: ${entries.length} entries, verifier has seen ${kh.seq}`);
    if (entries[kh.seq - 1].hashHex !== kh.headHash) return fail(`fork: entry @${kh.seq} differs from the head the verifier has seen`);
  }
  return { ok: true, why: [], head: { seq: entries.length, headHash: r.head }, epoch: state.epoch, pendingRotation: state.pending !== null, lastAnchorHash: prevAnchorHash };
}

// ---------- authority: log-bound, key-signed hops; fail closed ----------
/** Field rules of a GRANT body (design §4.2). Shared by the builder (throws) and the authorizer (ignores). */
function grantProblem(g) {
  if (g.v !== VERSION) return "bad version";
  if (!isId(g.run) || !isId(g.nodeId) || !isId(g.capId)) return "bad ids";
  if (!(g.parentCapId === null || isId(g.parentCapId))) return "bad parentCapId";
  if (!(g.issuer === TRUST_ROOT || isId(g.issuer))) return "bad issuer";
  if (!isId(g.toAgent) || g.toAgent === TRUST_ROOT) return "bad toAgent";
  if (!Array.isArray(g.scopes) || g.scopes.length < 1 || g.scopes.length > LIMITS.maxScopes || !g.scopes.every(isId) || new Set(g.scopes).size !== g.scopes.length) return "bad scopes";
  if (!isResource(g.resource, { allowWildcard: g.parentCapId === null })) return "bad resource";
  return null;
}
// Builders validate their inputs and THROW (a verifier would otherwise ignore or void the record silently — red-team L7-05).
export function makeGrant({ run, nodeId, capId, parentCapId = null, issuer, toAgent, resource, scopes }, issuerPriv) {
  const g = { v: VERSION, run, nodeId, capId, parentCapId, issuer, toAgent, resource, scopes: Array.isArray(scopes) ? [...scopes] : scopes };
  const why = grantProblem(g); if (why) throw new TypeError("makeGrant: " + why);
  if (!issuerPriv) throw new TypeError("makeGrant: issuer private key required");
  const grantJson = jcs(g);
  return { grantJson, issuerSig: edSign(issuerPriv, TAG.grant + grantJson) };
}
export function makeRevoke({ run, nodeId, capId, revoker }, revokerPriv) {
  if (!isId(run) || !isId(nodeId) || !isId(capId) || !(revoker === TRUST_ROOT || isId(revoker))) throw new TypeError("makeRevoke: bad run/nodeId/capId/revoker");
  if (!revokerPriv) throw new TypeError("makeRevoke: revoker private key required");
  const revokeJson = jcs({ v: VERSION, run, nodeId, capId, revoker });
  return { revokeJson, revokerSig: edSign(revokerPriv, TAG.revoke + revokeJson) };
}
export function makeAuthzRequest({ run, nodeId, capId, resource, scope, caller, headSeq, headHash }, callerPriv, nonce = b64(randomBytes(16))) {
  if (!isId(run) || !isId(nodeId) || !isId(capId) || !isResource(resource) || !isId(scope) || !isId(caller) || caller === TRUST_ROOT) throw new TypeError("makeAuthzRequest: bad run/nodeId/capId/resource/scope/caller");
  if (!isInt(headSeq) || !isHex64(headHash)) throw new TypeError("makeAuthzRequest: headSeq (int) and headHash (hex64) are required");
  const nb = ub64Strict(nonce); if (!nb || nb.length < 16) throw new TypeError("makeAuthzRequest: nonce must be strict base64 of >= 16 bytes");
  if (!callerPriv) throw new TypeError("makeAuthzRequest: caller private key required");
  const requestJson = jcs({ v: VERSION, run, nodeId, capId, resource, scope, caller, nonce, headSeq, headHash });
  return { requestJson, sigB64: edSign(callerPriv, TAG.authz + requestJson) };
}

/**
 * makeAuthorizer(entries, pins, { replayCache? }) -> { authorize, authorizeSigned, warnings, voided, grants, revoked }
 * MUST be run over entries that passed verifyLog under the same pins. Authority is a pure function
 * of GRANT and REVOKE entries plus pins (CLAIMs are ignored for every purpose). A GRANT whose body
 * is malformed, mis-bound (other run/nodeId) or not signed by its designated principal is IGNORED
 * (does not count as a capId occurrence); a well-formed signed GRANT that breaks a chain rule, or
 * shares its capId with another signed GRANT, is VOID (as are its descendants). Any well-formed
 * REVOKE bound to this log revokes (set semantics); its signature only attributes.
 */
export function makeAuthorizer(entries, pins, { replayCache = null } = {}) {
  const pv = verifyPins(pins);
  const warnings = [], voided = new Map(), grants = new Map(), revoked = new Set(), candidates = [], signedCount = new Map();
  const list = Array.isArray(entries) ? entries.slice() : []; // SNAPSHOT: the graph and the head binding see the same log (red-team L3-03)
  const principalKey = (id) => id === TRUST_ROOT ? pins.trustRootPub : (hasOwn(pins.agentPubs, id) ? pins.agentPubs[id] : null);
  if (pv.ok) {
    for (const e of list) { // pass 1: locally signed GRANTs
      if (!isPlainObject(e) || e.type !== "GRANT") continue;
      const body = parseCanonical(e.bodyJson, SCHEMA.grantBody);
      const g = body ? parseCanonical(body.grantJson, SCHEMA.grant) : null;
      const why = !body ? "body is not {grantJson, issuerSig}" : !g ? "grantJson not canonical / schema" : (grantProblem(g)
        ?? (g.run !== pins.run || g.nodeId !== pins.nodeId ? "bound to another log" : null)
        ?? (!edVerify(principalKey(g.issuer), TAG.grant + body.grantJson, body.issuerSig) ? "issuer signature invalid" : null));
      if (why) { warnings.push(`GRANT @${seqOf(e)} ignored: ${why}`); continue; }
      candidates.push({ ...g, seq: e.seq });
      signedCount.set(g.capId, (signedCount.get(g.capId) || 0) + 1);
    }
    const depthOf = (g) => { let d = 0; const guard = new Set(); while (g && g.parentCapId !== null && !guard.has(g.capId)) { guard.add(g.capId); g = grants.get(g.parentCapId); d++; } return d; };
    const chainProblem = (g) => {
      if (signedCount.get(g.capId) > 1) return "duplicate capId";
      if (g.parentCapId === null) return g.issuer === TRUST_ROOT ? null : "root grant not issued by trust-root";
      if (g.issuer === TRUST_ROOT) return "non-root grant issued by trust-root";
      const parent = grants.get(g.parentCapId);
      if (!parent) return voided.has(g.parentCapId) ? "parent void" : "parent missing or later in log";
      if (!(parent.seq < g.seq)) return "parent not earlier";
      if (g.issuer !== parent.toAgent) return "issuer is not the parent holder";
      if (!g.scopes.every((s) => parent.scopes.includes(s))) return "scope escalation";
      if (!covers(g.resource, parent.resource)) return "resource escalation";
      if (depthOf(parent) + 1 > LIMITS.maxDepth) return "delegation too deep";
      return null;
    };
    for (const g of candidates) { // pass 2: chain rules, in log order
      const why = chainProblem(g);
      if (why) { voided.set(g.capId, why); warnings.push(`GRANT ${g.capId} @${g.seq} void: ${why}`); continue; }
      grants.set(g.capId, g);
    }
    const byId = new Map(candidates.map((g) => [g.capId, g]));
    const authorizedRevokers = (capId) => { // trust root, every issuer along the signed ancestor chain, and the holder
      const out = new Set([TRUST_ROOT]); let g = byId.get(capId); const guard = new Set();
      if (g) out.add(g.toAgent);
      while (g && !guard.has(g.capId)) { guard.add(g.capId); out.add(g.issuer); g = g.parentCapId === null ? null : byId.get(g.parentCapId); }
      return out;
    };
    for (const e of list) { // REVOKEs
      if (!isPlainObject(e) || e.type !== "REVOKE") continue;
      const body = parseCanonical(e.bodyJson, SCHEMA.revokeBody);
      const rv = body ? parseCanonical(body.revokeJson, SCHEMA.revoke) : null;
      if (!rv || rv.v !== VERSION || !isId(rv.capId) || !(rv.revoker === TRUST_ROOT || isId(rv.revoker)) || !isId(rv.run) || !isId(rv.nodeId)) { warnings.push(`REVOKE @${seqOf(e)} ignored: malformed`); continue; }
      if (rv.run !== pins.run || rv.nodeId !== pins.nodeId) { warnings.push(`REVOKE @${seqOf(e)} ignored: bound to another log`); continue; }
      revoked.add(rv.capId);
      const key = principalKey(rv.revoker);
      const sigOk = !!key && edVerify(key, TAG.revoke + body.revokeJson, body.revokerSig);
      if (!(sigOk && authorizedRevokers(rv.capId).has(rv.revoker))) warnings.push(`REVOKE ${rv.capId} @${seqOf(e)} unattributed` + (sigOk ? " (revoker is not the trust root, an issuer in the chain, or the holder)" : " (bad or missing revoker signature)"));
    }
  }
  function ancestorsOf(capId) { const out = []; let g = grants.get(capId); const guard = new Set(); while (g && !guard.has(g.capId)) { guard.add(g.capId); out.push(g); g = g.parentCapId === null ? null : grants.get(g.parentCapId); } return out; }
  function authorize(capId, resource, scope, caller) {
    const deny = (why) => ({ allow: false, why, warnings });
    if (!pv.ok) return deny(pv.why);
    if (!isId(capId)) return deny("bad capId");
    if (!isResource(resource)) return deny("bad resource");
    if (!isId(scope) || !isId(caller) || caller === TRUST_ROOT) return deny("bad scope/caller");
    if (voided.has(capId)) return deny(`void grant: ${voided.get(capId)}`);
    const rec = grants.get(capId); if (!rec) return deny("no such capability");
    if (rec.toAgent !== caller) return deny("caller is not the holder");
    const chain = ancestorsOf(capId);
    for (const g of chain) if (revoked.has(g.capId)) return deny(`revoked: ${g.capId}`);
    if (chain[chain.length - 1].parentCapId !== null) return deny("broken chain");
    if (!rec.scopes.includes(scope) || !covers(resource, rec.resource)) return deny("out of scope");
    return { allow: true, why: "ok", chain: chain.map((g) => g.capId), warnings };
  }
  function authorizeSigned(requestJson, sigB64) {
    const deny = (why) => ({ allow: false, why, warnings });
    if (!pv.ok) return deny(pv.why);
    if (!replayCache || typeof replayCache.has !== "function" || typeof replayCache.add !== "function") return deny("no replay cache configured");
    const q = parseCanonical(requestJson, SCHEMA.authz);
    if (!q || q.v !== VERSION) return deny("bad request");
    if (q.run !== pins.run || q.nodeId !== pins.nodeId) return deny("request bound to another log");
    if (!isId(q.caller) || !hasOwn(pins.agentPubs, q.caller)) return deny("unknown caller");
    const nonce = ub64Strict(q.nonce); if (!nonce || nonce.length < 16) return deny("bad nonce");
    if (!isInt(q.headSeq) || q.headSeq > list.length || !isHex64(q.headHash) || list[q.headSeq - 1]?.hashHex !== q.headHash) return deny("request head is not a prefix of this log");
    if (!edVerify(pins.agentPubs[q.caller], TAG.authz + requestJson, sigB64)) return deny("request signature invalid");
    const rk = `${q.caller}|${q.nonce}`;
    if (replayCache.has(rk)) return deny("replayed request");
    replayCache.add(rk);
    return authorize(q.capId, q.resource, q.scope, q.caller);
  }
  return { authorize, authorizeSigned, warnings, voided, grants, revoked };
}

// ---------- equivocation: attribute forks (design §3.4) ----------
/**
 * detectEquivocation(anchors, pins, logs=[]) -> { fork, forks:[{kind, ...}] }
 * Two anchors of the pinned (run,nodeId) are INCONSISTENT when: same seq, different heads; same seq
 * and head but different anchor content; or seqs a<b where EITHER a supplied log that is an intact
 * chain from genesis and ends at head_b @b.seq does not contain head_a @a.seq (sound: the hash chain
 * makes that history the unique preimage of head_b), OR anchor b's prevAnchorHash chain, walked
 * through the supplied anchors, reaches genesis without anchor a. A missing log or a missing chain
 * link gives NO verdict: the detector never guesses. Only anchors with VERIFIED node signatures
 * (Ed25519 + ML-DSA under a pinned epoch key, or a key reached through a node-signed rotation
 * commitment) take part, so nobody is blamed for an artefact the coordinator did not sign.
 *  kind "coordinator": the coordinator signed both.   kind "witness": one witness id cosigned both.
 * Anchors of other nodes are ignored under these pins, so two honest nodes in one run never collide.
 */
export function detectEquivocation(anchors, pins, logs = []) {
  const forks = [];
  const p = verifyPins(pins); if (!p.ok) return { fork: false, forks, why: p.why };
  const logByHead = new Map();
  for (const L of Array.isArray(logs) ? logs : []) {
    if (!Array.isArray(L) || !L.length) continue;
    const r = verifyEntrySlice(L, { run: pins.run, nodeId: pins.nodeId, edPub: pins.nodeEdPub, prevHash: genesisEntry(pins.run, pins.nodeId), startSeq: 1 });
    if (r.ok) for (const e of L) logByHead.set(e.hashHex, L);
  }
  const parsed = [], byHash = new Map();
  for (const a of Array.isArray(anchors) ? anchors : []) {
    if (!hasExactKeys(a, SCHEMA.anchor)) continue;
    const cv = validateCommitting(a.cstr); if (cv.why) continue; const c = cv.c;
    if (c.run !== pins.run || c.nodeId !== pins.nodeId || c.edPub !== pins.nodeEdPub) continue;
    const rec = { a, c, seq: c.seq, head: c.headHash, epoch: c.epoch, anchorHash: anchorHash(a.cstr), prevAnchorHash: c.prevAnchorHash, nodeSigned: false, checked: false };
    parsed.push(rec); byHash.set(rec.anchorHash, rec);
  }
  const trusted = new Map(Object.keys(pins.epochPubs).map((e) => [Number(e), new Set([pins.epochPubs[e]])]));
  for (let changed = true; changed;) {
    changed = false;
    for (const r of parsed) {
      if (r.checked || !trusted.get(r.epoch)?.has(r.c.mldsaPub)) continue;
      r.checked = true;
      r.nodeSigned = edVerify(pins.nodeEdPub, TAG.anchorEd + r.a.cstr, r.a.nodeEdSig) && mldsaVerify(r.c.mldsaPub, TAG.anchorNode + r.a.cstr, r.a.nodeMldsaSig);
      if (!r.nodeSigned || r.c.nextEpochKeyHash === null) continue;
      changed = true;
      for (const s of parsed) if (s.epoch === r.epoch + 1 && nextEpochKeyHash(s.c.mldsaPub) === r.c.nextEpochKeyHash) { if (!trusted.has(s.epoch)) trusted.set(s.epoch, new Set()); trusted.get(s.epoch).add(s.c.mldsaPub); }
    }
  }
  const ancestry = new Map(); // rec -> { set: hashes on rec's prevAnchorHash chain, complete: reached the genesis literal }
  function ancestorsOf(rec) {   // walked once per anchor, so the pairwise pass is O(n^2) not O(n^3) (red-team L4-04)
    let m = ancestry.get(rec); if (m) return m;
    m = { set: new Set(), complete: false };
    const guard = new Set([rec.anchorHash]);
    for (let cur = rec; ;) {
      if (!isHex64(cur.prevAnchorHash)) { m.complete = true; break; } // genesis literal
      m.set.add(cur.prevAnchorHash);
      const next = byHash.get(cur.prevAnchorHash);
      if (!next) break;                                              // missing link: no verdict beyond this point
      if (guard.has(next.anchorHash)) { m.complete = true; break; }  // cycle (impossible with real hashes): closed
      guard.add(next.anchorHash); cur = next;
    }
    ancestry.set(rec, m); return m;
  }
  function chainIncludes(from, targetHash) { // true / false / null (a link is missing: no verdict)
    const m = ancestorsOf(from);
    return m.set.has(targetHash) ? true : m.complete ? false : null;
  }
  function inconsistent(x, y) { // evidence is MONOTONE: any positive proof is a fork; more evidence never hides one (red-team L4-1)
    const [a, b] = x.seq <= y.seq ? [x, y] : [y, x];
    if (a.anchorHash === b.anchorHash) return null;
    if (a.seq === b.seq) return a.head !== b.head ? "same seq, different heads" : "same seq and head, different anchor content (chain / epoch / rotation commitment)";
    const L = logByHead.get(b.head);
    if (L && L[b.seq - 1]?.hashHex === b.head && L[a.seq - 1]?.hashHex !== a.head) return `history behind head @${b.seq} does not contain the attested head @${a.seq}`;
    if (chainIncludes(b, a.anchorHash) === false) return `anchor chain behind seq ${b.seq} does not include the attested anchor @${a.seq}`;
    return null;
  }
  const groups = new Map();
  const add = (key, meta, r) => { if (!groups.has(key)) groups.set(key, { ...meta, recs: [] }); groups.get(key).recs.push(r); };
  // One record per STATEMENT (anchorHash): duplicate objects for one anchor are merged, their verified witness sets
  // united, so a pair is reported once however many copies the input holds (vectors D11b) and a witness whose
  // signature arrived on a second copy is still held to it.
  const uniq = new Map();
  for (const r of parsed) {
    if (!r.nodeSigned) continue;
    let u = uniq.get(r.anchorHash); if (!u) { u = { r, wids: new Set() }; uniq.set(r.anchorHash, u); }
    if (Array.isArray(r.a.witnessSigs)) for (const wid of countWitnessSigs(r.a, pins)) u.wids.add(wid);
  }
  for (const { r, wids } of uniq.values()) {
    add("coordinator", { kind: "coordinator" }, r);
    for (const wid of wids) add(`witness|${wid}`, { kind: "witness", witnessId: wid }, r);
  }
  for (const g of groups.values()) {
    const seen = new Set();
    for (let i = 0; i < g.recs.length; i++) for (let j = i + 1; j < g.recs.length; j++) {
      const reason = inconsistent(g.recs[i], g.recs[j]); if (!reason) continue;
      const [a, b] = g.recs[i].seq <= g.recs[j].seq ? [g.recs[i], g.recs[j]] : [g.recs[j], g.recs[i]];
      const sig = `${a.anchorHash}|${b.anchorHash}`; if (seen.has(sig)) continue; seen.add(sig);
      const f = { kind: g.kind, run: pins.run, nodeId: pins.nodeId, seqs: [a.seq, b.seq], heads: [a.head, b.head], anchorHashes: [a.anchorHash, b.anchorHash], reason };
      if (g.witnessId) f.witnessId = g.witnessId;
      if (a.seq === b.seq) f.seq = a.seq;
      forks.push(f);
    }
  }
  return { fork: forks.length > 0, forks };
}
