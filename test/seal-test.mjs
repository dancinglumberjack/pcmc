// =============================================================================
// PCMC v0.2 — test/seal-test.mjs — the seal v2 battery (S1..S55)
// =============================================================================
// Run:  node test/seal-test.mjs   (from the tree root; ESM, Node >= 22, @noble/post-quantum 0.7.1)
//
// The seal is a COMPOSITION of standard primitives (ML-KEM-768 + X25519 hybrid KEM, HKDF-SHA-256,
// AES-256-GCM, optional Ed25519 sender signature), not a new primitive, and not "unhackable".
// Every check below RUNS src/seal.mjs on an input and asserts on what src returns or on the REASON
// src gives for refusing it. Every negative check is paired with a positive control that takes the
// same code path (S1-S9, S34, S39, S48, S50, S53), so a check cannot pass by src refusing everything.
//
// WHAT THIS FILE PROVES (for the inputs it exercises):
//   * round trips: string / bytes / "" aad; binary, 1 MiB and empty plaintexts; JSON wire round trip
//   * the AAD is a caller-asserted expectation, never read from the envelope: a wrong aad fails with
//     an AEAD authentication error; an omitted or non-bytes aad is a TypeError (seal and open)
//   * the header {v,kem,aead} and the closed schema are enforced, with the reasons
//     "unsupported header field <k>" / "malformed envelope", before any key material is touched
//   * strict base64 and exact lengths for every field; the 16-byte GCM tag is pinned (a 15-, 12-,
//     17- or 0-byte tag is "malformed envelope", so Node's truncated-tag acceptance is unreachable)
//   * every ciphertext component (ct, epk, iv, tag, data) is integrity-bound: single bit flips,
//     cross-envelope component swaps and a wrong recipient all fail with the AEAD error
//   * at the API level the hybrid is an AND: a recipient secret with either KEM half wrong fails to
//     open, the ML-KEM public key is itself a KDF input, a composite recipient key opens only with the
//     composite secret, and low-order X25519 points (recipient key or epk) are refused at key agreement
//   * sender authentication fails closed both ways (signed envelope without expectedSender; unsigned
//     envelope with expectedSender), wrong id / wrong key / tampered body give distinct reasons, and the
//     sender identity is bound into the KEY: stripping the sender fields, or re-signing the envelope as
//     another principal, yields a signature that verifies but a ciphertext that no longer decrypts
//   * test hooks are inert unless process.env.PCMC_TEST_HOOKS === "1" exactly; with hooks on, fixed
//     seeds give byte-identical envelopes (their sha256 is printed as "VECTOR ..." for later pinning)
//   * S55, the only check that looks inside the KDF, re-derives the key from the formula documented in
//     src/seal.mjs (design §5.1) with Node's hkdf/X25519 and noble's decapsulate and decrypts the
//     vectors with it. Black-box checks cannot tell whether a shared secret really enters the key
//     (dropping ssX from the ikm leaves S24-S38 green, because ct, epk and xPub are bound too); S55 can.
//
// WHAT IT DOES NOT PROVE: the security of ML-KEM-768, X25519, HKDF, AES-GCM or Ed25519 themselves;
// IND-CCA security of the combiner (an argument, not a test); constant-time behaviour; forward secrecy
// or post-compromise security (none claimed: the recipient key is long-term); replay protection (none:
// open() is stateless, S7 documents it); hiding the plaintext LENGTH or the senderId (both in clear);
// anything about the rest of PCMC (chain, anchors, authority). A test proves what it exercises.
//
// Deterministic: no network, no timers, no PRNG except xorshift32 with seed 0x9E3779B9 (the 1 MiB
// plaintext) and the library's own key/IV generation; the vector section uses fixed byte patterns.
// One defect is left asserting the correct behaviour on purpose (S13, see the DEFECT comment).
// =============================================================================

import { hkdfSync, createDecipheriv, createPublicKey, diffieHellman } from "node:crypto";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { kemKeypair, seal, open, SEAL_LEN, SENDER_TAG } from "../src/seal.mjs";
import { edKeypair, edSign, edVerify, jcs, sha256, b64, ub64Strict } from "../src/pcmc.mjs";

// ---------------------------------------------------------------- harness ----
let checks = 0, fails = 0; const failedIds = [];
// Checks that expose a known defect in src and are left asserting the correct behaviour (see the DEFECT comment at each).
const DEFECTS = {}; // S13 (Node HKDF info cap -> RangeError above a 955-byte aad) was found by this battery and is FIXED in v0.2; S13/S13b/S13c now guard it.
const describe = (r) => r instanceof Uint8Array ? `Buffer(${r.length})` : String(JSON.stringify(r)).slice(0, 120);
const fmt = (d) => d === undefined ? "" : "  " + (typeof d === "string" ? d : JSON.stringify(d));
/** Evaluate a condition; a thunk is run inside try/catch so a throwing positive check becomes a FAIL line, not a crash. */
function evalCond(cond) { if (typeof cond !== "function") return { ok: !!cond }; try { return { ok: !!cond() }; } catch (e) { return { ok: false, threw: `threw ${e.constructor.name}: ${e.message}` }; } }
function check(id, name, cond, detail) {
  checks++; const r = evalCond(cond);
  if (r.ok) console.log(`PASS ${id} ${name}`); else { fails++; failedIds.push(id); console.log(`FAIL ${id} ${name}${fmt(r.threw ?? detail)}`); }
}
/** Each case is [label, fn, reasonRegex, ErrorClass?]: fn must throw, the message must match, the class must match. extraCond (value or thunk) is the paired positive control. */
function checkThrows(id, name, cases, extraCond = true, extraDetail = "") {
  const bad = [];
  for (const [label, fn, re, ctor] of cases) {
    try { const r = fn(); bad.push(`${label}: did not throw, returned ${describe(r)}`); }
    catch (e) {
      if (ctor && !(e instanceof ctor)) bad.push(`${label}: threw ${e.constructor.name} not ${ctor.name}: ${e.message}`);
      else if (!re.test(e.message)) bad.push(`${label}: unexpected reason: ${e.message}`);
    }
  }
  const x = evalCond(extraCond); if (!x.ok) bad.push(`positive control failed: ${x.threw ?? extraDetail}`);
  check(id, name, bad.length === 0, bad);
}
/** open() without throwing: { out } or { err }. */
const tryOpen = (secret, env, aad, opts) => { try { return { out: open(secret, env, aad, opts) }; } catch (e) { return { err: e.message }; } };
process.on("uncaughtException", (e) => {
  console.log(`FAIL S0 harness: an uncaught exception aborted the battery  ${e.constructor.name}: ${e.message}`);
  console.log(`\nSUMMARY seal-test: ${checks - fails}/${checks + 1} checks passed, ${fails + 1} failed (battery aborted)`);
  process.exit(1);
});

// Reasons src gives (the code is the ruler; regexes are anchored where the message is fixed).
const AUTH = /unable to authenticate/i;                               // Node AES-GCM: "Unsupported state or unable to authenticate data"
const MALFORMED = /^malformed envelope$/;
const HEADER = (k) => new RegExp(`^unsupported header field ${k}$`);
const AAD_TYPE = /aad \(string or bytes\) is required/;
const BAD_PUB = /^bad recipient public key$/;
const DERIV = /failed during derivation|degenerate shared secret/;    // OpenSSL ERR_OSSL_FAILED_DURING_DERIVATION, or src's own belt-and-braces
const HOOKS_OFF = /^test hooks are disabled/;
const SENDER_ARG = /^sender must be \{ id, priv \}$/;

// ---------------------------------------------------------------- helpers ----
const decode = (s) => { const u = ub64Strict(s); if (!u) throw new Error("test helper: field is not strict base64"); return Buffer.from(u); };
const flipBit = (s, byteIndex, bit = 0) => { const u = decode(s); u[byteIndex < 0 ? u.length + byteIndex : byteIndex] ^= (1 << bit); return b64(u); };
const resize = (s, n) => { const u = decode(s); return b64(n <= u.length ? u.subarray(0, n) : Buffer.concat([u, Buffer.alloc(n - u.length, 0x5a)])); };
const pattern = (len, start, step = 1) => Uint8Array.from({ length: len }, (_, i) => (start + i * step) & 0xff);
const B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
/** Same bytes, non-canonical encoding: set a padding bit in the last data character (only when the field has '=' padding). */
function nonCanonical(s) { const m = /^(.*?)([A-Za-z0-9+/])(=+)$/.exec(s); if (!m) throw new Error("test helper: field has no padding"); return m[1] + B64_ALPHABET[B64_ALPHABET.indexOf(m[2]) ^ 1] + m[3]; }
const toUrl = (s) => s.replace(/\+/g, "-").replace(/\//g, "_");
function xorshift32(seed) { let x = seed >>> 0; return () => { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; return x; }; }
const LOW_ORDER_U = { zero: Buffer.alloc(32), one: Buffer.concat([Buffer.from([1]), Buffer.alloc(31)]), pMinus1: Buffer.concat([Buffer.from([0xec]), Buffer.alloc(30, 0xff), Buffer.from([0x7f])]) };

// Test hooks must be OFF for sections A-F whatever the runner's environment; restored at the end.
const ORIGINAL_HOOKS = process.env.PCMC_TEST_HOOKS;
delete process.env.PCMC_TEST_HOOKS;

// ---------------------------------------------------------------- fixtures ----
const R = kemKeypair(), R2 = kemKeypair();                       // honest recipient, unrelated recipient
const orchestrator = edKeypair(), intruder = edKeypair();          // sender principals
const SENDER = { id: "orchestrator", priv: orchestrator.priv }, SENDER_PUB = { id: "orchestrator", pubB64: orchestrator.pubB64 };
const PT = "hello mesh: deploy token 7f3a-9c01", AAD = "ctx:mesh/zoneA";
const ENV = seal(R.pubB64, PT, AAD);                               // the honest envelope every negative below mutates
const ENV2 = seal(R.pubB64, PT, AAD);                              // a second honest envelope (component-swap donor)
const ENV_S = seal(R.pubB64, PT, AAD, { sender: SENDER });         // honest sender-signed envelope
const ENV_S2 = seal(R.pubB64, PT, AAD, { sender: SENDER });        // second signed envelope (signature-swap donor)
const FIELDS = ["v", "kem", "aead", "ct", "epk", "iv", "tag", "data"];

// =============================================================== A. round trips (positive controls)
check("S1", "round trip, string aad", () => open(R.secret, ENV, AAD).toString("utf8") === PT);
const AAD_BYTES = Buffer.from([0x00, 0xff, 0x80, 0x0a, 0x0d, 0x7c, 0x22]);
const envBytesAad = seal(R.pubB64, PT, AAD_BYTES);
check("S2", "round trip, bytes aad (Buffer on seal, fresh Uint8Array on open)", () => open(R.secret, envBytesAad, new Uint8Array(AAD_BYTES)).toString("utf8") === PT);
const envEmptyAad = seal(R.pubB64, PT, "");
check("S3", 'round trip, "" aad', () => open(R.secret, envEmptyAad, "").toString("utf8") === PT);
const BIN = pattern(256, 0); // every byte value once
check("S4", "round trip, binary plaintext (all 256 byte values) comes back byte-exact", () => open(R.secret, seal(R.pubB64, BIN, AAD), AAD).equals(Buffer.from(BIN)));
const rnd = xorshift32(0x9e3779b9); const BIG = Buffer.alloc(1 << 20); for (let i = 0; i < BIG.length; i += 4) BIG.writeUInt32LE(rnd(), i);
const envBig = seal(R.pubB64, BIG, AAD);
check("S5", "round trip, 1 MiB plaintext (xorshift32 seed 0x9E3779B9); data is exactly 1 MiB (GCM is length-preserving)", () => open(R.secret, envBig, AAD).equals(BIG) && decode(envBig.data).length === BIG.length);
const envEmpty = seal(R.pubB64, "", AAD), envEmptyB = seal(R.pubB64, Buffer.alloc(0), AAD);
check("S6", 'round trip, empty plaintext ("" and 0 bytes): data is "" on the wire and opens to 0 bytes', () => envEmpty.data === "" && open(R.secret, envEmpty, AAD).length === 0 && envEmptyB.data === "" && open(R.secret, envEmptyB, AAD).length === 0);
check("S7", "JSON wire round trip opens; open() is stateless, the same envelope opens twice (replay protection is NOT in the seal's scope)", () => open(R.secret, JSON.parse(JSON.stringify(ENV)), AAD).toString() === PT && open(R.secret, ENV, AAD).toString() === PT);
check("S8", "fresh randomness per seal: identical inputs give different ct, epk, iv, tag, data", () => ENV.ct !== ENV2.ct && ENV.epk !== ENV2.epk && ENV.iv !== ENV2.iv && ENV.tag !== ENV2.tag && ENV.data !== ENV2.data);
const envUtf8Aad = seal(R.pubB64, PT, Buffer.from("ctx:bytes", "utf8")), envZeroAad = seal(R.pubB64, PT, Buffer.alloc(0));
check("S9", 'aad is bytes: a string aad and its UTF-8 bytes are interchangeable, as are "" and 0 bytes', () =>
  open(R.secret, ENV, Buffer.from(AAD, "utf8")).toString() === PT && open(R.secret, envUtf8Aad, "ctx:bytes").toString() === PT &&
  open(R.secret, envEmptyAad, Buffer.alloc(0)).toString() === PT && open(R.secret, envZeroAad, "").toString() === PT);

// =============================================================== B. AAD is a caller expectation
checkThrows("S10", "wrong aad fails with the AEAD authentication error (the aad is never read from the envelope)", [
  ["aad + 1 char", () => open(R.secret, ENV, AAD + "x"), AUTH],
  ['aad ""', () => open(R.secret, ENV, ""), AUTH],
  ["sibling context", () => open(R.secret, ENV, "ctx:mesh/zoneB"), AUTH],
  ["another envelope's aad bytes", () => open(R.secret, ENV, AAD_BYTES), AUTH],
  ['"" envelope opened with a context', () => open(R.secret, envEmptyAad, AAD), AUTH],
]);
checkThrows("S11", "aad omitted -> TypeError on open() and on seal()", [
  ["open without aad", () => open(R.secret, ENV), AAD_TYPE, TypeError],
  ["seal without aad", () => seal(R.pubB64, PT), AAD_TYPE, TypeError],
]);
checkThrows("S12", "aad of a non-bytes type (number, null, array, object, boolean) -> TypeError on open() and seal()", [
  ["open aad 42", () => open(R.secret, ENV, 42), AAD_TYPE, TypeError],
  ["open aad null", () => open(R.secret, ENV, null), AAD_TYPE, TypeError],
  ["open aad array", () => open(R.secret, ENV, [AAD]), AAD_TYPE, TypeError],
  ["open aad object", () => open(R.secret, ENV, { aad: AAD }), AAD_TYPE, TypeError],
  ["open aad true", () => open(R.secret, ENV, true), AAD_TYPE, TypeError],
  ["seal aad 42", () => seal(R.pubB64, PT, 42), AAD_TYPE, TypeError],
  ["seal aad null", () => seal(R.pubB64, PT, null), AAD_TYPE, TypeError],
]);
// Found by this battery as a DEFECT and FIXED in v0.2: src/seal.mjs used the full context (69-byte fixed prefix +
// senderId + aad) as the HKDF `info` through Node's hkdfSync, which caps `info` at 1024 bytes (ERR_OUT_OF_RANGE), so
// seal() AND open() threw a Node RangeError for any aad longer than 955 bytes (955 - senderId.length when signed)
// while the API documents aad as unbounded. Fail-closed (no envelope was produced; a long wrong aad on open() surfaced
// as RangeError instead of an authentication failure), so not a confidentiality break. The seal now derives with an
// RFC 5869 HKDF over HMAC (byte-identical to hkdfSync where both are defined); these checks guard that.
{ const longAad = "a".repeat(2048); const r = (() => { try { return { out: open(R.secret, seal(R.pubB64, PT, longAad), longAad) }; } catch (e) { return { err: `${e.constructor.name}: ${e.message}` }; } })();
  check("S13", "a 2 KiB aad round-trips (the API states no aad size limit)", r.out && r.out.toString() === PT, r.err);
  const huge = Buffer.alloc(1 << 20, 0x61); const r2 = (() => { try { return { out: open(R.secret, seal(R.pubB64, PT, huge), huge) }; } catch (e) { return { err: `${e.constructor.name}: ${e.message}` }; } })();
  check("S13b", "a 1 MiB bytes aad round-trips", r2.out && r2.out.toString() === PT, r2.err);
  const r3 = (() => { try { open(R.secret, seal(R.pubB64, PT, longAad), "a".repeat(2047)); return { out: "opened" }; } catch (e) { return { err: `${e.constructor.name}: ${e.message}` }; } })();
  check("S13c", "a long WRONG aad is an authentication failure, not a RangeError", !r3.out && /Unsupported state|unable to authenticate/.test(r3.err), r3); }

// =============================================================== C. header and closed schema
checkThrows("S14", 'header tamper v (1, "2", 3, null) -> "unsupported header field v"', [1, "2", 3, null].map((v) => [`v=${JSON.stringify(v)}`, () => open(R.secret, { ...ENV, v }, AAD), HEADER("v")]));
checkThrows("S15", 'header tamper kem -> "unsupported header field kem"', ["ml-kem-768", "x25519", "ML-KEM-768+X25519", "ml-kem-1024+x25519", ""].map((kem) => [`kem=${JSON.stringify(kem)}`, () => open(R.secret, { ...ENV, kem }, AAD), HEADER("kem")]));
checkThrows("S16", 'header tamper aead -> "unsupported header field aead"', ["aes-128-gcm", "chacha20-poly1305", "none", "AES-256-GCM"].map((aead) => [`aead=${JSON.stringify(aead)}`, () => open(R.secret, { ...ENV, aead }, AAD), HEADER("aead")]));
checkThrows("S17", 'extra envelope member -> "malformed envelope" (closed schema, signed and unsigned)', [
  ["stored aad", () => open(R.secret, { ...ENV, aad: AAD }, AAD), MALFORMED],
  ["nonce", () => open(R.secret, { ...ENV, nonce: "AA==" }, AAD), MALFORMED],
  ["senderSig without senderId", () => open(R.secret, { ...ENV, senderSig: ENV_S.senderSig }, AAD), MALFORMED],
  ["signed envelope + extra", () => open(R.secret, { ...ENV_S, extra: 1 }, AAD, { expectedSender: SENDER_PUB }), MALFORMED],
]);
checkThrows("S18", 'missing envelope member (each of the 8; senderSig on a signed one) -> "malformed envelope"', [
  ...FIELDS.map((f) => [`missing ${f}`, () => { const m = { ...ENV }; delete m[f]; return open(R.secret, m, AAD); }, MALFORMED]),
  ["signed envelope missing senderSig", () => { const { senderSig, ...m } = ENV_S; return open(R.secret, m, AAD, { expectedSender: SENDER_PUB }); }, MALFORMED],
]);
checkThrows("S19", 'envelope that is not a plain object (null, undefined, string, array, number) -> "malformed envelope"', [
  ["null", () => open(R.secret, null, AAD), MALFORMED],
  ["undefined", () => open(R.secret, undefined, AAD), MALFORMED],
  ["JSON string", () => open(R.secret, JSON.stringify(ENV), AAD), MALFORMED],
  ["array", () => open(R.secret, [ENV], AAD), MALFORMED],
  ["number", () => open(R.secret, 7, AAD), MALFORMED],
]);
const urlCt = toUrl(ENV.ct); // ct is 1088 random bytes: a '+' or '/' is present with overwhelming probability; guard anyway
checkThrows("S20", 'non-strict base64 in a field (unpadded, non-canonical padding bits, whitespace, base64url, space) -> "malformed envelope"', [
  ["tag unpadded", () => open(R.secret, { ...ENV, tag: ENV.tag.replace(/=+$/, "") }, AAD), MALFORMED],
  ["tag non-canonical padding bit (same bytes)", () => open(R.secret, { ...ENV, tag: nonCanonical(ENV.tag) }, AAD), MALFORMED],
  ["tag + newline", () => open(R.secret, { ...ENV, tag: ENV.tag + "\n" }, AAD), MALFORMED],
  ["ct with an inner space", () => open(R.secret, { ...ENV, ct: ENV.ct.slice(0, 8) + " " + ENV.ct.slice(8) }, AAD), MALFORMED],
  ...(urlCt !== ENV.ct ? [["ct as base64url", () => open(R.secret, { ...ENV, ct: urlCt }, AAD), MALFORMED]] : []),
]);
checkThrows("S21", 'wrong field lengths (ct 1087/1089, epk 31/33, iv 11/13 bytes) -> "malformed envelope"', [
  ["ct 1087", () => open(R.secret, { ...ENV, ct: resize(ENV.ct, SEAL_LEN.mlkemCt - 1) }, AAD), MALFORMED],
  ["ct 1089", () => open(R.secret, { ...ENV, ct: resize(ENV.ct, SEAL_LEN.mlkemCt + 1) }, AAD), MALFORMED],
  ["epk 31", () => open(R.secret, { ...ENV, epk: resize(ENV.epk, 31) }, AAD), MALFORMED],
  ["epk 33", () => open(R.secret, { ...ENV, epk: resize(ENV.epk, 33) }, AAD), MALFORMED],
  ["iv 11", () => open(R.secret, { ...ENV, iv: resize(ENV.iv, 11) }, AAD), MALFORMED],
  ["iv 13", () => open(R.secret, { ...ENV, iv: resize(ENV.iv, 13) }, AAD), MALFORMED],
]);
checkThrows("S22", 'tag not exactly 16 bytes (15, 12, 17, 0) -> "malformed envelope" (truncated-tag acceptance is unreachable)', [
  ["15-byte tag", () => open(R.secret, { ...ENV, tag: resize(ENV.tag, 15) }, AAD), MALFORMED],
  ["12-byte tag", () => open(R.secret, { ...ENV, tag: resize(ENV.tag, 12) }, AAD), MALFORMED],
  ["17-byte tag", () => open(R.secret, { ...ENV, tag: resize(ENV.tag, 17) }, AAD), MALFORMED],
  ['"" tag', () => open(R.secret, { ...ENV, tag: "" }, AAD), MALFORMED],
], () => decode(ENV.tag).length === SEAL_LEN.tag && SEAL_LEN.tag === 16, "honest tag is not 16 bytes");
checkThrows("S23", 'field type confusion (ct as Buffer, data as number/array, iv as number) -> "malformed envelope"', [
  ["ct Buffer", () => open(R.secret, { ...ENV, ct: decode(ENV.ct) }, AAD), MALFORMED],
  ["data number", () => open(R.secret, { ...ENV, data: 5 }, AAD), MALFORMED],
  ["data array", () => open(R.secret, { ...ENV, data: [ENV.data] }, AAD), MALFORMED],
  ["iv number", () => open(R.secret, { ...ENV, iv: 12 }, AAD), MALFORMED],
]);

// =============================================================== D. ciphertext integrity (each pairs with S1)
checkThrows("S24", "bit flip in ct (first byte, last byte) -> AEAD failure (ML-KEM implicit rejection changes the key)", [
  ["ct[0]^1", () => open(R.secret, { ...ENV, ct: flipBit(ENV.ct, 0, 0) }, AAD), AUTH],
  ["ct[-1]^0x80", () => open(R.secret, { ...ENV, ct: flipBit(ENV.ct, -1, 7) }, AAD), AUTH],
]);
// epk[31] bit 7 is the bit X25519 masks: the shared secret is unchanged, only the KDF binding of the raw epk bytes catches it.
checkThrows("S25", "bit flip in epk (first byte; the X25519-masked top bit) -> AEAD failure (epk bytes are a KDF input)", [
  ["epk[0]^1", () => open(R.secret, { ...ENV, epk: flipBit(ENV.epk, 0, 0) }, AAD), AUTH],
  ["epk[31]^0x80 (masked by X25519)", () => open(R.secret, { ...ENV, epk: flipBit(ENV.epk, 31, 7) }, AAD), AUTH],
]);
checkThrows("S26", "bit flip in iv -> AEAD failure", [
  ["iv[0]^1", () => open(R.secret, { ...ENV, iv: flipBit(ENV.iv, 0, 0) }, AAD), AUTH],
  ["iv[-1]^0x80", () => open(R.secret, { ...ENV, iv: flipBit(ENV.iv, -1, 7) }, AAD), AUTH],
]);
checkThrows("S27", "bit flip in tag -> AEAD failure", [
  ["tag[0]^1", () => open(R.secret, { ...ENV, tag: flipBit(ENV.tag, 0, 0) }, AAD), AUTH],
  ["tag[-1]^0x80", () => open(R.secret, { ...ENV, tag: flipBit(ENV.tag, -1, 7) }, AAD), AUTH],
]);
checkThrows("S28", 'data tamper (bit flips, truncation, extension, emptied to "") -> AEAD failure, never a wrong plaintext', [
  ["data[0]^1", () => open(R.secret, { ...ENV, data: flipBit(ENV.data, 0, 0) }, AAD), AUTH],
  ["data[-1]^0x80", () => open(R.secret, { ...ENV, data: flipBit(ENV.data, -1, 7) }, AAD), AUTH],
  ["data minus last byte", () => open(R.secret, { ...ENV, data: resize(ENV.data, decode(ENV.data).length - 1) }, AAD), AUTH],
  ["data plus one byte", () => open(R.secret, { ...ENV, data: resize(ENV.data, decode(ENV.data).length + 1) }, AAD), AUTH],
  ['data "" (the empty-plaintext shortcut still authenticates)', () => open(R.secret, { ...ENV, data: "" }, AAD), AUTH],
]);
checkThrows("S29", "wrong recipient secret -> AEAD failure", [["R2 opens R's envelope", () => open(R2.secret, ENV, AAD), AUTH]]);
checkThrows("S30", "component swapped in from another honest envelope to the same recipient (ct, epk, iv, data+tag) -> AEAD failure", [
  ["ct from ENV2", () => open(R.secret, { ...ENV, ct: ENV2.ct }, AAD), AUTH],
  ["epk from ENV2", () => open(R.secret, { ...ENV, epk: ENV2.epk }, AAD), AUTH],
  ["iv from ENV2", () => open(R.secret, { ...ENV, iv: ENV2.iv }, AAD), AUTH],
  ["data+tag from ENV2", () => open(R.secret, { ...ENV, data: ENV2.data, tag: ENV2.tag }, AAD), AUTH],
], () => open(R.secret, ENV2, AAD).toString() === PT, "donor envelope ENV2 does not open on its own");

// =============================================================== E. the hybrid: both KEMs matter (at the API level; S55 looks inside)
const PUB = decode(R.pubB64), PUB2 = decode(R2.pubB64);
const ML = (u) => u.subarray(0, SEAL_LEN.mlkemPub), XP = (u) => u.subarray(SEAL_LEN.mlkemPub);
checkThrows("S31", 'recipient pub of wrong length / encoding (ML-KEM half only, +1 byte, "", number, undefined, base64url) -> "bad recipient public key"', [
  ["1184 bytes (ML-KEM half only)", () => seal(b64(ML(PUB)), PT, AAD), BAD_PUB],
  ["1217 bytes", () => seal(b64(Buffer.concat([PUB, Buffer.alloc(1)])), PT, AAD), BAD_PUB],
  ['""', () => seal("", PT, AAD), BAD_PUB],
  ["number", () => seal(1216, PT, AAD), BAD_PUB],
  ["undefined", () => seal(undefined, PT, AAD), BAD_PUB],
  ...(toUrl(R.pubB64) !== R.pubB64 ? [["base64url", () => seal(toUrl(R.pubB64), PT, AAD), BAD_PUB]] : []),
], PUB.length === SEAL_LEN.mlkemPub + SEAL_LEN.xPub, "honest recipient pub is not 1184 + 32 bytes");
checkThrows("S32", "recipient pub whose X25519 half is a low-order point (u = 0, u = 1) -> seal() refuses at key agreement", [
  ["x half = 0", () => seal(b64(Buffer.concat([ML(PUB), LOW_ORDER_U.zero])), PT, AAD), DERIV],
  ["x half = 1", () => seal(b64(Buffer.concat([ML(PUB), LOW_ORDER_U.one])), PT, AAD), DERIV],
]);
checkThrows("S33", "recipient pub whose ML-KEM half has out-of-range coefficients (all 0xff) -> seal() refuses (FIPS 203 modulus check)", [
  ["ml half = 0xff*1184", () => seal(b64(Buffer.concat([Buffer.alloc(SEAL_LEN.mlkemPub, 0xff), XP(PUB)])), PT, AAD), /wrong publicKey modulus/],
]);
const pubMixed = b64(Buffer.concat([ML(PUB), XP(PUB2)]));           // R's ML-KEM half + R2's X25519 half
const secretMixed = { mlkemSk: R.secret.mlkemSk, mlkemPub: R.secret.mlkemPub, x25519Priv: R2.secret.x25519Priv };
const envMixed = seal(pubMixed, PT, AAD);
checkThrows("S34", "composite recipient (R's ML-KEM half + R2's X25519 half): opens ONLY with the composite secret; R alone and R2 alone fail", [
  ["R alone", () => open(R.secret, envMixed, AAD), AUTH],
  ["R2 alone", () => open(R2.secret, envMixed, AAD), AUTH],
], () => open(secretMixed, envMixed, AAD).toString() === PT, "composite secret did not open the composite envelope");
checkThrows("S35", "x25519 key correct, ML-KEM key wrong -> open() fails (the ML-KEM half matters at the API level)", [
  ["R.x + R2.mlkem", () => open({ mlkemSk: R2.secret.mlkemSk, mlkemPub: R2.secret.mlkemPub, x25519Priv: R.secret.x25519Priv }, ENV, AAD), AUTH],
]);
checkThrows("S36", "ML-KEM key correct, x25519 key wrong -> open() fails (the X25519 half matters at the API level)", [
  ["R.mlkem + R2.x", () => open({ mlkemSk: R.secret.mlkemSk, mlkemPub: R.secret.mlkemPub, x25519Priv: R2.secret.x25519Priv }, ENV, AAD), AUTH],
]);
checkThrows("S36b", "ML-KEM SECRET wrong with the right ML-KEM public key and x25519 key -> AEAD failure (isolates ssM as a KDF input: only the decapsulated secret differs)", [
  ["R2.mlkemSk + R.mlkemPub + R.x", () => open({ mlkemSk: R2.secret.mlkemSk, mlkemPub: R.secret.mlkemPub, x25519Priv: R.secret.x25519Priv }, ENV, AAD), AUTH],
]);
checkThrows("S36c", "a malformed recipient secret is a TypeError, not a crash inside the KEM", [
  ["null", () => open(null, ENV, AAD), /bad recipient secret/, TypeError],
  ["string", () => open("secret", ENV, AAD), /bad recipient secret/, TypeError],
  ["missing x25519Priv", () => open({ mlkemSk: R.secret.mlkemSk, mlkemPub: R.secret.mlkemPub }, ENV, AAD), /bad recipient secret/, TypeError],
]);
checkThrows("S37", "ML-KEM secret correct but the ML-KEM PUBLIC key wrong -> AEAD failure (the recipient public key is a KDF input)", [
  ["R.mlkemSk + R2.mlkemPub + R.x", () => open({ mlkemSk: R.secret.mlkemSk, mlkemPub: R2.secret.mlkemPub, x25519Priv: R.secret.x25519Priv }, ENV, AAD), AUTH],
]);
checkThrows("S38", "epk = low-order point (32 zero bytes, u = 1, u = p-1) -> open() throws at key agreement (not merely a tag failure)", [
  ["epk = 0", () => open(R.secret, { ...ENV, epk: b64(LOW_ORDER_U.zero) }, AAD), DERIV],
  ["epk = 1", () => open(R.secret, { ...ENV, epk: b64(LOW_ORDER_U.one) }, AAD), DERIV],
  ["epk = p-1", () => open(R.secret, { ...ENV, epk: b64(LOW_ORDER_U.pMinus1) }, AAD), DERIV],
]);

// =============================================================== F. sender authentication
check("S39", "sender-signed round trip with expectedSender (positive control); envelope carries senderId/senderSig", () => open(R.secret, ENV_S, AAD, { expectedSender: SENDER_PUB }).toString() === PT && ENV_S.senderId === "orchestrator" && typeof ENV_S.senderSig === "string" && Object.keys(ENV_S).length === 10);
checkThrows("S40", 'sender-signed envelope opened without expectedSender -> "expectedSender is required" (fails closed)', [
  ["no options", () => open(R.secret, ENV_S, AAD), /expectedSender is required/],
  ["expectedSender null", () => open(R.secret, ENV_S, AAD, { expectedSender: null }), /expectedSender is required/],
]);
checkThrows("S41", 'wrong expectedSender id, or tampered senderId -> "sender mismatch"', [
  ["expect intruder", () => open(R.secret, ENV_S, AAD, { expectedSender: { id: "intruder", pubB64: orchestrator.pubB64 } }), /^sender mismatch$/],
  ["expect trust-root", () => open(R.secret, ENV_S, AAD, { expectedSender: { id: "trust-root", pubB64: orchestrator.pubB64 } }), /^sender mismatch$/],
  ["senderId rewritten to intruder", () => open(R.secret, { ...ENV_S, senderId: "intruder" }, AAD, { expectedSender: SENDER_PUB }), /^sender mismatch$/],
]);
checkThrows("S42", 'wrong expectedSender key (another principal, missing, garbage) -> "sender signature invalid"', [
  ["intruder's key", () => open(R.secret, ENV_S, AAD, { expectedSender: { id: "orchestrator", pubB64: intruder.pubB64 } }), /^sender signature invalid$/],
  ["no pubB64", () => open(R.secret, ENV_S, AAD, { expectedSender: { id: "orchestrator" } }), /^sender signature invalid$/],
  ["garbage pubB64", () => open(R.secret, ENV_S, AAD, { expectedSender: { id: "orchestrator", pubB64: "not base64!" } }), /^sender signature invalid$/],
]);
checkThrows("S43", 'unsigned envelope opened with expectedSender -> "expected a sender-signed envelope" (fails closed)', [
  ["ENV + expectedSender", () => open(R.secret, ENV, AAD, { expectedSender: SENDER_PUB }), /^expected a sender-signed envelope$/],
]);
// The strip-and-re-sign attack: the intruder removes orchestrator's signature, writes its own id and signs. The signature
// VERIFIES under the intruder's key (control below), yet the envelope no longer decrypts, because senderId is in the KDF context.
const { senderSig: _dropped, ...unsignedPart } = ENV_S;
const forged = { ...unsignedPart, senderId: "intruder" }; forged.senderSig = edSign(intruder.priv, SENDER_TAG + jcs(forged));
const forgedSigVerifies = edVerify(intruder.pubB64, SENDER_TAG + jcs((({ senderSig, ...rest }) => rest)(forged)), forged.senderSig);
checkThrows("S44", "strip senderSig and re-sign as intruder: signature verifies as intruder but the envelope no longer decrypts (sender bound into the key)", [
  ["open as intruder", () => open(R.secret, forged, AAD, { expectedSender: { id: "intruder", pubB64: intruder.pubB64 } }), AUTH],
], forgedSigVerifies, "forged signature does not verify under the intruder key");
const { senderId: _sid, senderSig: _ssig, ...strippedToUnsigned } = ENV_S;
checkThrows("S45", "strip both sender fields: a well-formed UNSIGNED envelope results, and it does not decrypt (sender bound into the key)", [
  ["open stripped envelope without expectedSender", () => open(R.secret, strippedToUnsigned, AAD), AUTH],
], Object.keys(strippedToUnsigned).length === 8, "stripped envelope is not the 8-member unsigned shape");
checkThrows("S46", 'any change to a signed envelope (data bit flip, iv swap, senderSig swapped from a sibling envelope by the same sender) -> "sender signature invalid" (checked before decryption)', [
  ["data[0]^1", () => open(R.secret, { ...ENV_S, data: flipBit(ENV_S.data, 0, 0) }, AAD, { expectedSender: SENDER_PUB }), /^sender signature invalid$/],
  ["iv from ENV_S2", () => open(R.secret, { ...ENV_S, iv: ENV_S2.iv }, AAD, { expectedSender: SENDER_PUB }), /^sender signature invalid$/],
  ["senderSig from ENV_S2", () => open(R.secret, { ...ENV_S, senderSig: ENV_S2.senderSig }, AAD, { expectedSender: SENDER_PUB }), /^sender signature invalid$/],
]);
checkThrows("S47", "signed envelope, right sender, wrong aad -> AEAD failure (sender and context bindings hold together)", [
  ["aad zoneB", () => open(R.secret, ENV_S, "ctx:mesh/zoneB", { expectedSender: SENDER_PUB }), AUTH],
]);
const id64 = "s".repeat(64), sender64 = edKeypair();
const env64 = seal(R.pubB64, PT, AAD, { sender: { id: id64, priv: sender64.priv } });
checkThrows("S48", 'seal() sender validation: id "trust-root", invalid ids ("a b", "", 65 chars), missing priv -> TypeError; a 64-char id is accepted and round-trips', [
  ["trust-root", () => seal(R.pubB64, PT, AAD, { sender: { id: "trust-root", priv: orchestrator.priv } }), SENDER_ARG, TypeError],
  ['"a b"', () => seal(R.pubB64, PT, AAD, { sender: { id: "a b", priv: orchestrator.priv } }), SENDER_ARG, TypeError],
  ['""', () => seal(R.pubB64, PT, AAD, { sender: { id: "", priv: orchestrator.priv } }), SENDER_ARG, TypeError],
  ["65 chars", () => seal(R.pubB64, PT, AAD, { sender: { id: "s".repeat(65), priv: orchestrator.priv } }), SENDER_ARG, TypeError],
  ["no priv", () => seal(R.pubB64, PT, AAD, { sender: { id: "orchestrator" } }), SENDER_ARG, TypeError],
  ["priv null", () => seal(R.pubB64, PT, AAD, { sender: { id: "orchestrator", priv: null } }), SENDER_ARG, TypeError],
], () => env64.senderId === id64 && open(R.secret, env64, AAD, { expectedSender: { id: id64, pubB64: sender64.pubB64 } }).toString() === PT, "64-char sender id did not round-trip");

// =============================================================== G. test hooks and deterministic vectors
// Fixed byte patterns (pattern(len, start): byte i = start + i). Nothing here is secret; they exist so the vector is reproducible.
const VEC = { mlkemSeed: pattern(64, 0x00), xPriv: pattern(32, 0x40), edSeed: pattern(32, 0x60), kemSeed: pattern(32, 0x80), ephXPriv: pattern(32, 0xa0), iv: pattern(12, 0xc0), pt: "PCMC/v2 seal vector 1", aad: "vector-aad-1" };
const HOOK = { iv: VEC.iv, kemSeed: VEC.kemSeed, xPriv: VEC.ephXPriv };
const hooksOffCases = (label) => [
  [`${label}: test {iv,kemSeed,xPriv}`, () => seal(R.pubB64, PT, AAD, { test: HOOK }), HOOKS_OFF],
  [`${label}: test {}`, () => seal(R.pubB64, PT, AAD, { test: {} }), HOOKS_OFF],
];
// Each case must RUN while its env value is set (the guard reads process.env at call time), so run them inline.
const s49bad = [];
const runOff = (label, fn) => { try { const r = fn(); s49bad.push(`${label}: did not throw, returned ${describe(r)}`); } catch (e) { if (!HOOKS_OFF.test(e.message)) s49bad.push(`${label}: ${e.message}`); } };
for (const [label, fn] of hooksOffCases("env unset")) runOff(label, fn);
for (const v of ["true", "0", " 1", "1 ", "yes"]) { process.env.PCMC_TEST_HOOKS = v; runOff(`env=${JSON.stringify(v)}`, () => seal(R.pubB64, PT, AAD, { test: HOOK })); }
delete process.env.PCMC_TEST_HOOKS;
check("S49", 'test hooks are inert unless PCMC_TEST_HOOKS === "1" exactly (unset, "true", "0", " 1", "1 ", "yes" all refuse with "test hooks are disabled")', s49bad.length === 0, s49bad);
process.env.PCMC_TEST_HOOKS = "1";
const RV = kemKeypair({ mlkemSeed: VEC.mlkemSeed, xPriv: VEC.xPriv }), RVb = kemKeypair({ mlkemSeed: VEC.mlkemSeed, xPriv: VEC.xPriv });
const v1 = seal(RV.pubB64, VEC.pt, VEC.aad, { test: HOOK }), v2 = seal(RV.pubB64, VEC.pt, VEC.aad, { test: HOOK });
const v1Open = tryOpen(RV.secret, v1, VEC.aad);
check("S50", "hooks on: seeded recipient keys are identical; fixed iv/kemSeed/xPriv give byte-identical envelopes that open (vector sha256 printed below)",
  () => RV.pubB64 === RVb.pubB64 && jcs(v1) === jcs(v2) && v1Open.out?.toString() === VEC.pt && decode(v1.iv).equals(Buffer.from(VEC.iv)) && decode(v1.ct).length === SEAL_LEN.mlkemCt && decode(v1.epk).length === SEAL_LEN.xPub && decode(v1.tag).length === SEAL_LEN.tag,
  { same_pub: RV.pubB64 === RVb.pubB64, identical: jcs(v1) === jcs(v2), opened: v1Open.out?.toString(), err: v1Open.err });
console.log(`VECTOR S50 unsigned  sha256(jcs(envelope)) = ${sha256(jcs(v1))}  (recipient pub sha256 = ${sha256(RV.pubB64)})`);
const vIv = seal(RV.pubB64, VEC.pt, VEC.aad, { test: { ...HOOK, iv: pattern(12, 0xd0) } });
const vKem = seal(RV.pubB64, VEC.pt, VEC.aad, { test: { ...HOOK, kemSeed: pattern(32, 0x90) } });
const vX = seal(RV.pubB64, VEC.pt, VEC.aad, { test: { ...HOOK, xPriv: pattern(32, 0xb0) } });
const vFree = seal(RV.pubB64, VEC.pt, VEC.aad);
check("S51", "hooks on: each hook steers exactly its component (iv -> iv/tag/data; kemSeed -> ct; xPriv -> epk); without `test` the envelope is fresh", () =>
  vIv.iv !== v1.iv && vIv.tag !== v1.tag && vIv.data !== v1.data && vIv.ct === v1.ct && vIv.epk === v1.epk &&
  vKem.ct !== v1.ct && vKem.epk === v1.epk && vKem.iv === v1.iv &&
  vX.epk !== v1.epk && vX.ct === v1.ct && vX.iv === v1.iv &&
  vFree.ct !== v1.ct && vFree.epk !== v1.epk && vFree.iv !== v1.iv &&
  [vIv, vKem, vX, vFree].every((e) => open(RV.secret, e, VEC.aad).toString() === VEC.pt));
checkThrows("S52", 'hooks on: malformed hook values are refused (iv 11 bytes -> "iv must be 12 bytes"; kemSeed 31 bytes -> ML-KEM length error; xPriv 31 bytes -> key import error)', [
  ["iv 11", () => seal(RV.pubB64, VEC.pt, VEC.aad, { test: { ...HOOK, iv: pattern(11, 0xc0) } }), /^iv must be 12 bytes$/],
  ["kemSeed 31", () => seal(RV.pubB64, VEC.pt, VEC.aad, { test: { ...HOOK, kemSeed: pattern(31, 0x80) } }), /length 32/],
  ["xPriv 31", () => seal(RV.pubB64, VEC.pt, VEC.aad, { test: { ...HOOK, xPriv: pattern(31, 0xa0) } }), /asn1|not enough data|invalid/i],
]);
const SV = edKeypair(VEC.edSeed), SVb = edKeypair(VEC.edSeed);
const sv1 = seal(RV.pubB64, VEC.pt, VEC.aad, { sender: { id: "vector-sender", priv: SV.priv }, test: HOOK });
const sv2 = seal(RV.pubB64, VEC.pt, VEC.aad, { sender: { id: "vector-sender", priv: SVb.priv }, test: HOOK });
const sv1Open = tryOpen(RV.secret, sv1, VEC.aad, { expectedSender: { id: "vector-sender", pubB64: SV.pubB64 } });
check("S53", "hooks on: the sender-signed vector is byte-identical too (Ed25519 is deterministic) and opens with expectedSender; same ct/epk/iv as the unsigned vector (same hooks) but different tag/data (sender is in the key)",
  () => SV.pubB64 === SVb.pubB64 && jcs(sv1) === jcs(sv2) && sv1Open.out?.toString() === VEC.pt && sv1.ct === v1.ct && sv1.epk === v1.epk && sv1.iv === v1.iv && sv1.tag !== v1.tag && sv1.data !== v1.data,
  { identical: jcs(sv1) === jcs(sv2), opened: sv1Open.out?.toString(), err: sv1Open.err });
console.log(`VECTOR S53 signed    sha256(jcs(envelope)) = ${sha256(jcs(sv1))}  (sender pub sha256 = ${sha256(SV.pubB64)})`);
delete process.env.PCMC_TEST_HOOKS;
checkThrows("S54", "after unsetting PCMC_TEST_HOOKS the hooks are inert again (read at call time, not cached)", hooksOffCases("env unset again"));
if (ORIGINAL_HOOKS !== undefined) process.env.PCMC_TEST_HOOKS = ORIGINAL_HOOKS;

// =============================================================== H. formula conformance (the one look inside the KDF)
// Re-derive the key exactly as documented in the src/seal.mjs header (design §5.1), with Node's hkdf/X25519/AES-GCM and
// noble's decapsulate called directly; the tags, salt and header JCS are spelled out as literals so a silent change to any
// of them, or a dropped KDF input (ssM, ssX, ct, epk, xPub, mlkemPub), makes this check fail while S24-S38 stay green.
function independentOpen(secret, env, aad, senderId = "") {
  const ct = decode(env.ct), epk = decode(env.epk), iv = decode(env.iv), tag = decode(env.tag), data = env.data === "" ? Buffer.alloc(0) : decode(env.data);
  const ssM = Buffer.from(ml_kem768.decapsulate(ct, secret.mlkemSk));
  const epkKey = createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b656e032100", "hex"), epk]), format: "der", type: "spki" });
  const ssX = diffieHellman({ privateKey: secret.x25519Priv, publicKey: epkKey });
  const spki = createPublicKey(secret.x25519Priv).export({ type: "spki", format: "der" }), xPub = spki.subarray(spki.length - 32);
  const context = Buffer.concat([Buffer.from('PCMC/v2/seal|{"aead":"aes-256-gcm","kem":"ml-kem-768+x25519","v":2}|' + senderId + "|", "utf8"), Buffer.from(aad, "utf8")]);
  const ikm = Buffer.concat([ssM, ssX, ct, epk, xPub, Buffer.from(secret.mlkemPub)]);
  const key = Buffer.from(hkdfSync("sha256", ikm, Buffer.from("PCMC/v2/seal-salt|", "utf8"), context, 32));
  const d = createDecipheriv("aes-256-gcm", key, iv, { authTagLength: 16 }); d.setAAD(context); d.setAuthTag(tag);
  return Buffer.concat([d.update(data), d.final()]);
}
checkThrows("S55", "independent re-derivation of the documented KDF (ssM||ssX||ct||epk||xPub||mlkemPub, fixed salt, context as info and AAD) decrypts the vectors and a fresh envelope; with the sender omitted from the context it does not", [
  ["signed vector re-derived without the senderId", () => independentOpen(RV.secret, sv1, VEC.aad, ""), AUTH],
], () => independentOpen(RV.secret, v1, VEC.aad).toString() === VEC.pt && independentOpen(RV.secret, sv1, VEC.aad, "vector-sender").toString() === VEC.pt && independentOpen(R.secret, ENV, AAD).toString() === PT, "re-derived key does not decrypt the honest envelopes");

// =============================================================== summary
console.log(`\nSUMMARY seal-test: ${checks - fails}/${checks} checks passed, ${fails} failed${failedIds.length ? "  FAILED: " + failedIds.join(", ") : ""}`);
for (const id of failedIds) if (DEFECTS[id]) console.log(`NOTE ${id} is a documented DEFECT in src (left failing on purpose): ${DEFECTS[id]}`);
process.exit(fails ? 1 : 0);
