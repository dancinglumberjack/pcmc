// =============================================================================
// PCMC v0.2 — test-vector GENERATOR (design §6.6)                  test/gen-vectors.mjs
// =============================================================================
// Writes test/vectors/*.json and test/vectors/VECTORS.md from FIXED seeds through the public
// API of src/pcmc.mjs and src/seal.mjs.
//     $env:PCMC_TEST_HOOKS = "1"; node test/gen-vectors.mjs
// Byte-identical on every run: no randomness, no timestamps, deterministic ML-DSA signing,
// seeded ML-KEM encapsulation, fixed IVs and X25519 ephemerals (seal test hooks).
//
// WHAT THIS PROVES: that the reference implementation reproduces, from documented seeds, the
// exact bytes (preimages, hashes, signatures, envelopes) a clean-room implementation must match,
// and that the HAND-WRITTEN expectations in this file (JCS/base64/id/resource outcomes, authority
// decisions, refusal strings, detector verdicts) agree with the reference: the generator ABORTS
// and writes nothing on any disagreement, except for items marked `knownDivergence`, where the
// specification says one thing and the code does another. Those vectors follow the SPEC and are
// reported (see VECTORS.md "Known divergences"), never patched around.
// WHAT THIS DOES NOT PROVE: that the protocol is secure, that these cases are exhaustive, or that
// any other implementation is byte-compatible until it passes test/check-vectors.mjs and
// test/verify_vectors.py. A passing run proves what it exercises and nothing more.
//
// Honesty framing: PCMC is a COMPOSITION of standardized primitives (SHA-256, Ed25519, ML-DSA-65,
// ML-KEM-768, X25519, HKDF-SHA-256, AES-256-GCM), not a new primitive, and not "unhackable".
//
// Import note: the only import outside ../src is ml_kem768 from @noble/post-quantum (already the
// reference's dependency). It is used ONLY to read the ML-KEM shared secret of each seeded
// encapsulation so seal.json can publish `ssM` and the derived key; without that, a verifier with
// no FIPS 203 library (test/verify_vectors.py) could not check the HKDF and AES-GCM stages at all.
// The generator asserts that the ciphertext obtained this way equals the envelope's `ct`.
//
// Source-file hygiene: non-ASCII characters and JSON `\uXXXX` escape TEXTS are built at runtime
// (U(codepoint) / E("hex4")) so that no editor or tool can silently normalise them in this file.
// =============================================================================

import { writeFileSync, mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { createHash, createDecipheriv, createPrivateKey, createPublicKey, diffieHellman } from "node:crypto"; // generator-only: independent AES-GCM / X25519 cross-checks of the published intermediates
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import {
  VERSION, ALG_SET, TAG, SCHEMA, LEN, LIMITS, jcs, parseCanonical, ub64Strict, b64, utf8, sha256, isId, isHex64, isInt, isEdPub,
  isResource, covers, edKeypair, edSign, edVerify, mldsaKeypair, mldsaSign, mldsaVerify, nextEpochKeyHash, genesisEntry,
  genesisAnchor, entryPreimage, makeNode, anchorHash, witnessSign, buildCommitting, validateCommitting, makeWitness, makeAnchor,
  verifyPins, verifyAnchor, verifyLog, makeGrant, makeRevoke, makeAuthzRequest, makeAuthorizer, detectEquivocation,
} from "../src/pcmc.mjs";
import { SEAL_HEADER_JCS, SEAL_TAG, SEAL_SALT, SENDER_TAG, SEAL_LEN, aadBytes, sealContext, kemKeypair, deriveSealKey, seal, open } from "../src/seal.mjs";

if (process.env.PCMC_TEST_HOOKS !== "1") {
  console.error('gen-vectors: the seal vectors need the deterministic test hooks. Run:  $env:PCMC_TEST_HOOKS = "1"; node test/gen-vectors.mjs');
  process.exit(2);
}

const HERE = dirname(fileURLToPath(import.meta.url));
const OUT = join(HERE, "vectors");
const hex = (u8) => Buffer.from(u8).toString("hex");
const unhex = (h) => new Uint8Array(Buffer.from(h, "hex"));
const b64ToHex = (s) => { const u = ub64Strict(s); if (!u) throw new Error("not strict base64: " + s); return hex(u); };
const sha256hex = (...parts) => { const h = createHash("sha256"); for (const p of parts) h.update(typeof p === "string" ? utf8(p) : p); return h.digest("hex"); };
const expect = (cond, msg) => { if (!cond) { console.error("gen-vectors: EXPECTATION FAILED: " + msg); process.exit(1); } };
const divergences = []; // { where, spec, code } — reported in VECTORS.md, never patched
const U = (cp) => String.fromCodePoint(cp);      // the raw character
const E = (hex4) => "\\u" + hex4;                 // the six-character JSON escape text \uXXXX
const BS = "\\";                                  // one backslash

// ---------- seeds: every secret is sha256("PCMC/v0.2/vectors/seed|<label>") (|| sha256("…|<label>|1") when 64 bytes are needed) ----------
const SEEDS = []; // { label, bytes, hex } documented in VECTORS.md
function seedBytes(label, n = 32) {
  const out = Buffer.concat([unhex(sha256(`PCMC/v0.2/vectors/seed|${label}`)), unhex(sha256(`PCMC/v0.2/vectors/seed|${label}|1`))]).subarray(0, n);
  SEEDS.push({ label, bytes: n, hex: hex(out) });
  return new Uint8Array(out);
}
const edOf = (name) => ({ name, ...edKeypair(seedBytes(`ed25519/${name}`)) });
const mlOf = (name) => ({ name, ...mldsaKeypair(seedBytes(`ml-dsa-65/${name}`)) });

const RUN = "vec-run-1";
const trustRoot = edOf("trust-root"), orchestrator = edOf("orchestrator"), worker = edOf("worker"), auditor = edOf("auditor"), mallory = edOf("mallory");
const stranger = edOf("stranger"); // never registered in any pins
const n1ed = edOf("node-n1"), n2ed = edOf("node-n2"), n3ed = edOf("node-n3");
const ep1 = mlOf("n1-epoch-1"), ep2 = mlOf("n1-epoch-2"), ep3 = mlOf("n1-epoch-3-never-used"), n2ep1 = mlOf("n2-epoch-1"), n3ep1 = mlOf("n3-epoch-1");
// Witnesses are built the way §3.2 requires of deployments: tofu OFF and trustOrigin configured for every log they witness.
const witnesses = ["w1", "w2", "w3"].map((id) => makeWitness(id, { seed: seedBytes(`ml-dsa-65/witness-${id}`), deterministic: true, tofu: false }));
const [w1, w2, w3] = witnesses;
for (const w of witnesses) {
  w.trustOrigin(RUN, "n1", { edPub: n1ed.pubB64, epoch1Pub: ep1.pubB64 });
  w.trustOrigin(RUN, "n2", { edPub: n2ed.pubB64, epoch1Pub: n2ep1.pubB64 });
  w.trustOrigin(RUN, "n3", { edPub: n3ed.pubB64, epoch1Pub: n3ep1.pubB64 });
}
const AGENTS = { orchestrator, worker, auditor, mallory };
const agentPubs = Object.fromEntries(Object.entries(AGENTS).map(([k, v]) => [k, v.pubB64]));
const witnessPubs = Object.fromEntries(witnesses.map((w) => [w.id, w.pubB64]));
const basePins = (nodeId, nodeEd, epochPubs) => ({ v: VERSION, run: RUN, nodeId, nodeEdPub: nodeEd.pubB64, trustRootPub: trustRoot.pubB64, agentPubs: { ...agentPubs }, epochPubs: { ...epochPubs }, minEpoch: 1, witnessPubs: { ...witnessPubs }, k: 2, knownHead: null });
const clone = (v) => JSON.parse(JSON.stringify(v));

// =============================================================================
// jcs.json — RFC 8785 behaviour. Expectations are HAND-DERIVED from RFC 8785 / ECMAScript
// Number::toString and asserted against the reference below.
// =============================================================================
const DEL = U(0x7f), LS = U(0x2028), PS = U(0x2029), EACUTE = U(0xe9), EURO = U(0x20ac), GRIN = U(0x1f600), FI = U(0xfb01);
const jcsAccept = (name, inputText, canonical, note) => ({ name, inputText, jcs: canonical, parseCanonicalAccepts: inputText === canonical, ...(note ? { note } : {}) });
const jcsScalar = (name, inputText, canonical, note) => ({ name, inputText, jcs: canonical, parseCanonicalAccepts: false, scope: "jcs-only (parseCanonical accepts plain objects only)", ...(note ? { note } : {}) });
const jcsReject = (name, inputText, reason, knownDivergence) => ({ name, inputText, jcs: null, parseCanonicalAccepts: false, reject: true, reason, ...(knownDivergence ? { knownDivergence } : {}) });
const SURROGATE_NOTE = "RFC 8785 §3.2.2.2 note: a lone surrogate has no UTF-8 form, so two implementations could never agree on its bytes; it MUST be an error (spec §1.1 / §6.6). JavaScript's JSON.parse accepts the escape, so the reference rejects it in jcs() with String.prototype.isWellFormed(); a strict parser in another language must scan for it";
const JCS_ITEMS = [
  // --- numbers (ECMAScript Number::toString; RFC 8785 §3.2.2.3) ---
  jcsAccept("num-1.0", '{"n":1.0}', '{"n":1}', "1.0 parses to the double 1; the text is not canonical"),
  jcsAccept("num-1e21", '{"n":1e21}', '{"n":1e+21}', "exponent form starts at 1e21, with an explicit '+'"),
  jcsAccept("num-1e+21-canonical", '{"n":1e+21}', '{"n":1e+21}'),
  jcsAccept("num-1e20", '{"n":1e20}', '{"n":100000000000000000000}', "below 1e21 numbers are written positionally"),
  jcsAccept("num-1e-7", '{"n":1e-7}', '{"n":1e-7}', "exponent form below 1e-6"),
  jcsAccept("num-1e-6", '{"n":1e-6}', '{"n":0.000001}'),
  jcsAccept("num-0.000001-canonical", '{"n":0.000001}', '{"n":0.000001}'),
  jcsAccept("num-negative-zero-int", '{"n":-0}', '{"n":0}', "-0 serializes as 0"),
  jcsAccept("num-negative-zero-float", '{"n":-0.0}', '{"n":0}'),
  jcsAccept("num-0.1+0.2", '{"n":0.30000000000000004}', '{"n":0.30000000000000004}', "shortest round-trip digits"),
  jcsAccept("num-2^53-1", '{"n":9007199254740991}', '{"n":9007199254740991}', "largest strict integer"),
  jcsAccept("num-2^53+1-rounds", '{"n":9007199254740993}', '{"n":9007199254740992}', "JSON numbers are doubles: 2^53+1 rounds to 2^53, so the text is not canonical. A language with big integers must still treat the literal as a double here."),
  jcsAccept("num-1E2", '{"n":1E2}', '{"n":100}'),
  jcsAccept("num-100.0", '{"n":100.0}', '{"n":100}'),
  jcsAccept("num-1.50", '{"n":1.50}', '{"n":1.5}'),
  jcsAccept("num-1.5e300", '{"n":1.5e300}', '{"n":1.5e+300}'),
  jcsAccept("num-min-subnormal", '{"n":5e-324}', '{"n":5e-324}'),
  jcsAccept("num-max-double", '{"n":1.7976931348623157e308}', '{"n":1.7976931348623157e+308}'),
  jcsAccept("num-21-digits-positional", '{"n":123456789012345680000}', '{"n":123456789012345680000}', "1.2345678901234568e20 has n=21 digits before the point: positional"),
  jcsAccept("num-22-digits-exponent", '{"n":1234567890123456800000}', '{"n":1.2345678901234568e+21}'),
  jcsAccept("num-0.1", '{"n":0.1}', '{"n":0.1}'),
  jcsAccept("num-negative-small", '{"n":-1.5e-10}', '{"n":-1.5e-10}'),
  jcsAccept("num-100", '{"n":100}', '{"n":100}'),
  jcsReject("num-1e400-overflow", '{"n":1e400}', "parses to Infinity; JCS throws on non-finite numbers"),
  jcsReject("num-NaN-literal", '{"n":NaN}', "NaN is not JSON (RFC 8259). Note: Python json.loads ACCEPTS NaN unless parse_constant rejects it"),
  jcsReject("num-Infinity-literal", '{"n":Infinity}', "not JSON; same Python caveat"),
  jcsReject("num-negative-Infinity-literal", '{"n":-Infinity}', "not JSON; same Python caveat"),
  jcsReject("num-leading-zero", '{"n":01}', "invalid JSON number"),
  jcsReject("num-plus-sign", '{"n":+1}', "invalid JSON number"),
  jcsReject("num-leading-dot", '{"n":.5}', "invalid JSON number"),
  jcsReject("num-trailing-dot", '{"n":1.}', "invalid JSON number"),
  jcsReject("num-hex", '{"n":0x10}', "invalid JSON number"),
  // --- strings (RFC 8785 §3.2.2.2) ---
  jcsAccept("str-quote-backslash", `{"s":"a${BS}"b${BS}${BS}c"}`, `{"s":"a${BS}"b${BS}${BS}c"}`),
  jcsAccept("str-control-1f-lowercase", `{"s":"${E("001f")}"}`, `{"s":"${E("001f")}"}`, "control characters use lowercase " + BS + "u00xx"),
  jcsAccept("str-control-1f-uppercase", `{"s":"${E("001F")}"}`, `{"s":"${E("001f")}"}`),
  jcsAccept("str-del-escaped", `{"s":"${E("007f")}"}`, `{"s":"${DEL}"}`, "U+007F is NOT a control character for JSON: emitted raw"),
  jcsAccept("str-del-raw", `{"s":"${DEL}"}`, `{"s":"${DEL}"}`),
  jcsAccept("str-u2028-u2029-escaped", `{"s":"${E("2028")}${E("2029")}"}`, `{"s":"${LS}${PS}"}`, "U+2028/U+2029 are emitted raw (ECMAScript JSON.stringify does not escape them)"),
  jcsAccept("str-u2028-u2029-raw", `{"s":"${LS}${PS}"}`, `{"s":"${LS}${PS}"}`),
  jcsAccept("str-e-acute-raw", `{"s":"${EACUTE}"}`, `{"s":"${EACUTE}"}`),
  jcsAccept("str-e-acute-escaped", `{"s":"${E("00e9")}"}`, `{"s":"${EACUTE}"}`),
  jcsAccept("str-emoji-raw", `{"s":"${GRIN}"}`, `{"s":"${GRIN}"}`, "U+1F600: four UTF-8 bytes, two UTF-16 code units"),
  jcsAccept("str-emoji-escaped-pair", `{"s":"${E("d83d")}${E("de00")}"}`, `{"s":"${GRIN}"}`, "a VALID surrogate pair written as escapes is decoded and emitted raw"),
  jcsAccept("str-short-escapes", `{"s":"${BS}b${BS}f${BS}n${BS}r${BS}t"}`, `{"s":"${BS}b${BS}f${BS}n${BS}r${BS}t"}`),
  jcsAccept("str-long-escapes-to-short", `{"s":"${E("0008")}${E("000c")}${E("000a")}${E("000d")}${E("0009")}"}`, `{"s":"${BS}b${BS}f${BS}n${BS}r${BS}t"}`),
  jcsAccept("str-solidus-escaped", `{"s":"${BS}/"}`, '{"s":"/"}', "'/' is never escaped"),
  jcsAccept("str-nul", `{"s":"${E("0000")}"}`, `{"s":"${E("0000")}"}`),
  jcsAccept("str-key-with-escapes", `{"a${BS}"b":1}`, `{"a${BS}"b":1}`),
  jcsAccept("str-rfc8785-example", `{"s":"${E("20ac")}$${E("000F")}${E("000a")}A'${E("0042")}${E("0022")}${E("005c")}${BS}${BS}${BS}"${BS}/"}`,
    `{"s":"${EURO}$${E("000f")}${BS}nA'B${BS}"${BS}${BS}${BS}${BS}${BS}"/"}`, "the string from RFC 8785 Appendix B"),
  jcsReject("str-lone-high-surrogate", `{"s":"${E("d800")}"}`, "lone high surrogate. " + SURROGATE_NOTE),
  jcsReject("str-lone-low-surrogate", `{"s":"${E("dc00")}"}`, "lone low surrogate (same rule)"),
  jcsReject("str-lone-surrogate-in-key", `{"${E("dfff")}":1}`, "lone surrogate in a member name (same rule)"),
  jcsReject("str-reversed-surrogate-pair", `{"s":"${E("de00")}${E("d83d")}"}`, "low surrogate followed by high surrogate: two lone surrogates, not a pair"),
  jcsReject("str-raw-lone-surrogate-after-pair", `{"s":"${E("d83d")}${E("de00")}${E("d83d")}"}`, "a valid pair followed by a lone high surrogate"),
  jcsReject("str-raw-control-char", '{"s":"\t"}', "an unescaped control character (a real TAB byte) is invalid JSON"),
  jcsReject("str-bad-escape", `{"s":"${BS}q"}`, "invalid escape"),
  jcsReject("str-short-unicode-escape", `{"s":"${BS}u12"}`, "invalid escape"),
  // --- member ordering (UTF-16 code units, RFC 8785 §3.2.3) ---
  jcsAccept("keys-integer-like-sorted", '{"10":1,"9":2,"a":3}', '{"10":1,"9":2,"a":3}', "\"10\" < \"9\" < \"a\" as strings; never numeric order"),
  jcsAccept("keys-integer-like-unsorted", '{"a":3,"9":2,"10":1}', '{"10":1,"9":2,"a":3}'),
  jcsAccept("keys-utf16-not-codepoint-order", `{"${GRIN}":1,"${FI}":2,"a":3}`, `{"a":3,"${GRIN}":1,"${FI}":2}`, "U+1F600 is 0xD83D 0xDE00 in UTF-16 and sorts BEFORE U+FB01 (the ligature fi); code-point order would put U+FB01 first"),
  jcsAccept("keys-case", '{"B":1,"a":2,"A":3,"b":4}', '{"A":3,"B":1,"a":2,"b":4}'),
  jcsAccept("keys-empty-first", '{"a":2,"":1}', '{"":1,"a":2}'),
  jcsAccept("keys-ascii-before-latin1", `{"${EACUTE}":1,"z":2}`, `{"z":2,"${EACUTE}":1}`),
  jcsAccept("keys-prototype-names", '{"__proto__":1,"constructor":2}', '{"__proto__":1,"constructor":2}', "own-property semantics: these are ordinary members"),
  jcsReject("keys-duplicate", '{"a":1,"a":2}', "duplicate member (JSON.parse keeps the last; re-emission differs; a strict parser rejects outright)"),
  jcsReject("keys-duplicate-nested", '{"a":{"b":1,"b":2}}', "duplicate member in a nested object"),
  // --- structure ---
  jcsAccept("struct-empties-and-literals", '{"a":[],"b":{},"c":[[]],"d":[{}],"e":null,"f":true,"g":false}', '{"a":[],"b":{},"c":[[]],"d":[{}],"e":null,"f":true,"g":false}'),
  jcsAccept("struct-nested", '{"a":{"b":{"c":[1,[2,[3,{"d":[]}]]]}}}', '{"a":{"b":{"c":[1,[2,[3,{"d":[]}]]]}}}'),
  jcsAccept("struct-empty-object", '{}', '{}'),
  jcsAccept("struct-whitespace", '{ "a" : 1 }', '{"a":1}', "whitespace is not canonical"),
  jcsAccept("struct-trailing-newline", '{"a":1}\n', '{"a":1}'),
  jcsAccept("struct-crlf", '{"a":1}\r\n', '{"a":1}'),
  jcsReject("struct-trailing-comma", '{"a":1,}', "invalid JSON"),
  jcsReject("struct-single-quotes", "{'a':1}", "invalid JSON"),
  jcsReject("struct-comment", '{"a":1}//c', "comments are not JSON"),
  jcsReject("struct-unquoted-key", '{a:1}', "invalid JSON"),
  jcsReject("struct-null-top-level-for-parseCanonical", 'null', "parseCanonical accepts plain objects only (null, arrays and scalars are rejected)"),
  // --- scalars: jcs() only ---
  jcsScalar("scalar-array", '[1,2,"x"]', '[1,2,"x"]'),
  jcsScalar("scalar-array-whitespace", '[ 1 , 2 ]', '[1,2]'),
  jcsScalar("scalar-1e21", '1e21', '1e+21'),
  jcsScalar("scalar-string", '"str"', '"str"'),
  jcsScalar("scalar-true", 'true', 'true'),
];
for (const it of JCS_ITEMS) {
  const pc = parseCanonical(it.inputText);
  if (it.jcs !== null) {
    let parsed; try { parsed = JSON.parse(it.inputText); } catch (e) { expect(false, `${it.name}: inputText must parse: ${e.message}`); }
    expect(jcs(parsed) === it.jcs, `${it.name}: jcs(parse(inputText)) = ${JSON.stringify(jcs(parsed))}, hand expectation ${JSON.stringify(it.jcs)}`);
    expect((pc !== null) === it.parseCanonicalAccepts, `${it.name}: parseCanonical acceptance mismatch`);
    if (pc) expect(jcs(pc) === it.inputText, `${it.name}: canonical text must round-trip`);
  } else if (it.knownDivergence) {
    if (pc !== null) divergences.push({ where: `jcs.json ${it.name}`, spec: "reject (§6.6; RFC 8785 §3.2.2.2 note on lone surrogates)", code: `parseCanonical(${JSON.stringify(it.inputText)}) returns ${jcs(pc)}` });
    else expect(false, `${it.name}: marked knownDivergence but the reference now rejects — drop the marker`);
  } else expect(pc === null, `${it.name}: expected parseCanonical to reject`);
}

// =============================================================================
// b64.json — §1.2 strict base64. decodedHex is hand-derived; the generator asserts the reference agrees.
// =============================================================================
const b64ok = (input, decodedHex, note) => ({ input, accept: true, decodedHex, ...(note ? { note } : {}) });
const b64no = (input, reason) => ({ input, accept: false, reason });
const B64_ITEMS = [
  b64no("", "empty string is rejected everywhere except the seal's data field"),
  b64ok("AA==", "00"), b64ok("AAA=", "0000"), b64ok("AAAA", "000000"),
  b64ok("AQ==", "01", "'Q' = 010000: the low 4 pad bits are zero"),
  b64no("AB==", "non-zero pad bits ('B' = 000001 carries 0001 in the 4 pad bits); decodes non-strictly to 00"),
  b64ok("AAE=", "0001", "'E' = 000100: the low 2 pad bits are zero"),
  b64no("AAF=", "non-zero pad bits ('F' = 000101); decodes non-strictly to 0001"),
  b64no("AAB=", "non-zero pad bits ('B' = 000001); decodes non-strictly to 0000"),
  b64no("AA", "unpadded"), b64no("AAA", "unpadded"), b64no("A", "unpadded / impossible length"),
  b64no("AA===", "over-padded"), b64no("AAAA=", "over-padded"), b64no("AAAA==", "over-padded"), b64no("====", "padding only"), b64no("A===", "impossible padding"),
  b64no("AA=A", "padding in the middle"),
  b64ok("+/8=", "fbff", "standard alphabet '+' and '/'"),
  b64no("-_8=", "base64url alphabet"),
  b64no("+/8=\n", "trailing newline"), b64no(" +/8=", "leading space"), b64no("+/8= ", "trailing space"), b64no("+/\t8=", "embedded tab"),
  b64ok("Zm9v", "666f6f"), b64ok("Zm9vYg==", "666f6f62"), b64ok("Zm9vYmE=", "666f6f6261"), b64ok("Zm9vYmFy", "666f6f626172"),
  b64no("Zm9vYmE", "unpadded"), b64no("Zm9vYmF=", "non-zero pad bits ('F')"), b64no("Zm9vYh==", "non-zero pad bits ('h' = 100001)"),
  b64ok("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "00".repeat(32), "32 zero bytes (an Ed25519-length key)"),
  b64no("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB=", "32-byte length but the pad bits are set"),
  b64ok("//////////////////////////////////////////8=", "ff".repeat(32), "32 bytes of 0xff"),
  b64no("AA" + EACUTE + "=", "non-ASCII character"),
  b64no("QUJD" + U(0), "embedded NUL"),
];
for (const it of B64_ITEMS) {
  const u = ub64Strict(it.input);
  if (it.accept) { expect(u !== null, `b64 ${JSON.stringify(it.input)} should be accepted`); expect(hex(u) === it.decodedHex, `b64 ${it.input} decoded ${hex(u)} != ${it.decodedHex}`); }
  else expect(u === null, `b64 ${JSON.stringify(it.input)} should be rejected`);
}
expect(ub64Strict(123) === null && ub64Strict(null) === null, "non-strings are rejected");

// =============================================================================
// ids.json — §1.3 identifiers, §4.3 resources and covers(). Hand-derived; asserted.
// =============================================================================
const seg32 = Array(32).fill("s").join("/"), seg33 = Array(33).fill("s").join("/");
const long512 = "a".repeat(512), long513 = "a".repeat(513);
const ID_ITEMS = [
  { value: "a", isId: true }, { value: "team1", isId: true }, { value: "team10", isId: true }, { value: "A.b-c_d", isId: true },
  { value: "x".repeat(64), isId: true, note: "64 characters: the maximum" }, { value: "x".repeat(65), isId: false, note: "65 characters" },
  { value: "", isId: false }, { value: "a b", isId: false }, { value: "a/b", isId: false, note: "'/' is a resource separator, not an id character" },
  { value: "n1\n", isId: false, note: "trailing newline: the match is against the WHOLE string (JS ^...$ without the m flag; Python re.fullmatch, NOT re.match)" },
  { value: EACUTE, isId: false }, { value: "a" + U(0), isId: false }, { value: "Team1", isId: true, note: "case-sensitive: Team1 and team1 are different ids" },
  { value: "trust-root", isId: true, note: "matches the id grammar but is RESERVED for the trust-root principal (see agentIds)" },
  { value: "constructor", isId: true, note: "valid id; lookups must use own-property semantics" }, { value: "__proto__", isId: true, note: "valid id; lookups must use own-property semantics" },
  { value: "..", isId: true, note: "valid as an ID (ids have no path semantics); invalid as a resource segment" },
];
for (const it of ID_ITEMS) expect(isId(it.value) === it.isId, `isId(${JSON.stringify(it.value)}) should be ${it.isId}`);
const AGENT_ID_ITEMS = [ // checked through verifyPins: agentPubs = { <value>: <a valid 32-byte key> }
  { value: "worker", validAgentId: true }, { value: "trust-root", validAgentId: false, why: "reserved (§1.3): `pins: bad agentPubs`" },
  { value: "constructor", validAgentId: true, why: "own-property lookup; a prototype name is an ordinary id" },
  { value: "team 1", validAgentId: false, why: "not an id" }, { value: "x".repeat(65), validAgentId: false, why: "too long" },
];
const RESOURCE_ITEMS = [ // query = isResource(value) (wildcard never allowed); rootGrant = isResource(value, { allowWildcard: true })
  { value: "mesh/team1", query: true, rootGrant: true }, { value: "a", query: true, rootGrant: true }, { value: "A.b-c_d/e_f", query: true, rootGrant: true },
  { value: "*", query: false, rootGrant: true, note: "root wildcard: only on a GRANT with parentCapId null; never in a query" },
  { value: "*/a", query: false, rootGrant: false }, { value: "a/*", query: false, rootGrant: false },
  { value: "a/../b", query: false, rootGrant: false, note: "'..' segment" }, { value: "./a", query: false, rootGrant: false, note: "'.' segment" },
  { value: "a/.", query: false, rootGrant: false }, { value: "a/", query: false, rootGrant: false, note: "trailing slash" }, { value: "/a", query: false, rootGrant: false, note: "leading slash" },
  { value: "a//b", query: false, rootGrant: false, note: "empty segment" }, { value: "", query: false, rootGrant: false },
  { value: "...", query: true, rootGrant: true, note: "three dots is an ordinary segment (only exactly '.' and '..' are refused)" },
  { value: ".hidden/..x", query: true, rootGrant: true }, { value: "a b", query: false, rootGrant: false }, { value: "a/" + EACUTE, query: false, rootGrant: false },
  { value: seg32, query: true, rootGrant: true, note: "32 segments: the maximum" }, { value: seg33, query: false, rootGrant: false, note: "33 segments" },
  { value: long512, query: true, rootGrant: true, note: "512 characters: the maximum" }, { value: long513, query: false, rootGrant: false, note: "513 characters" },
  { value: "team1\n", query: false, rootGrant: false, note: "fullmatch semantics" },
];
for (const it of RESOURCE_ITEMS) { expect(isResource(it.value) === it.query, `isResource(${JSON.stringify(it.value.slice(0, 40))}) query`); expect(isResource(it.value, { allowWildcard: true }) === it.rootGrant, `isResource(${JSON.stringify(it.value.slice(0, 40))}, wildcard)`); }
const COVERS_ITEMS = [ // covers(child, parent) on VALID resources
  { child: "mesh/team10", parent: "mesh/team1", covers: false, note: "segment boundary: team1 does not cover team10" },
  { child: "mesh/team1", parent: "mesh/team1", covers: true }, { child: "mesh/team1/x", parent: "mesh/team1", covers: true }, { child: "mesh/team1/x/y", parent: "mesh/team1", covers: true },
  { child: "mesh/team1", parent: "mesh/team1/x", covers: false }, { child: "mesh", parent: "mesh/team1", covers: false },
  { child: "anything/at/all", parent: "*", covers: true }, { child: "mesh/Team1", parent: "mesh/team1", covers: false, note: "case-sensitive" },
  { child: "mesh/team1-x", parent: "mesh/team1", covers: false }, { child: "mesh/team1.x", parent: "mesh/team1", covers: false },
];
for (const it of COVERS_ITEMS) expect(covers(it.child, it.parent) === it.covers, `covers(${it.child}, ${it.parent})`);

// =============================================================================
// keys.json — seeded raw public keys. RFC 8032 TEST 1 is a published known answer (hand constant).
// =============================================================================
const RFC8032_SEED = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const RFC8032_PUB = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const RFC8032_SIG_EMPTY = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
const rfcKp = edKeypair(unhex(RFC8032_SEED));
expect(b64ToHex(rfcKp.pubB64) === RFC8032_PUB, "RFC 8032 TEST 1 public key");
expect(b64ToHex(edSign(rfcKp.priv, "")) === RFC8032_SIG_EMPTY, "RFC 8032 TEST 1 signature of the empty message");
const seedHexOf = (label) => SEEDS.find((s) => s.label === label).hex;
const edKeyItem = (k) => ({ name: k.name, alg: "ed25519", seedHex: seedHexOf(`ed25519/${k.name}`), pubHex: b64ToHex(k.pubB64), pubB64: k.pubB64, pubLen: LEN.edPub });
const mlKeyItem = (name, pubB64, label) => ({ name, alg: "ml-dsa-65", seedHex: seedHexOf(label), pubSha256: sha256hex(ub64Strict(pubB64)), pubHex: b64ToHex(pubB64), pubB64, pubLen: LEN.mldsaPub });
const RECIP_MLKEM_SEED = seedBytes("ml-kem-768/seal-recipient", 64), RECIP_X_PRIV = seedBytes("x25519/seal-recipient");
const recipient = kemKeypair({ mlkemSeed: RECIP_MLKEM_SEED, xPriv: RECIP_X_PRIV });
const recipRaw = ub64Strict(recipient.pubB64);
expect(recipRaw.length === SEAL_LEN.mlkemPub + SEAL_LEN.xPub, "recipient key length 1216");
const recipMlkemPub = recipRaw.subarray(0, SEAL_LEN.mlkemPub), recipXPub = recipRaw.subarray(SEAL_LEN.mlkemPub);
// isEdPub (§1.6): hand-listed encodings. The eight small-order points of Ed25519 and the non-canonical encodings are
// published constants (RFC 8032 §5.1.3 decoding; "Taming the many EdDSAs", Chalkias et al. 2020, Table 1).
const edKeyOf = (hexStr) => b64(unhex(hexStr));
const flipSign = (hexStr) => { const u = unhex(hexStr); u[31] ^= 0x80; return hex(u); };
const ED_PUB_VALIDITY = [
  { name: "rfc8032-test1", pubHex: RFC8032_PUB, pubB64: edKeyOf(RFC8032_PUB), isEdPub: true, why: "canonical, on the curve, prime order" },
  { name: "rfc8032-test1-negated", pubHex: flipSign(RFC8032_PUB), pubB64: edKeyOf(flipSign(RFC8032_PUB)), isEdPub: true, why: "the sign bit flipped encodes -A: a different valid key of the same order" },
  { name: "node-n1", pubHex: b64ToHex(n1ed.pubB64), pubB64: n1ed.pubB64, isEdPub: true, why: "a seeded key" },
  { name: "identity", pubHex: "01" + "00".repeat(31), pubB64: edKeyOf("01" + "00".repeat(31)), isEdPub: false, why: "the neutral element (0,1): order 1" },
  { name: "order-2", pubHex: "ec" + "ff".repeat(30) + "7f", pubB64: edKeyOf("ec" + "ff".repeat(30) + "7f"), isEdPub: false, why: "(0,-1): order 2" },
  { name: "order-4-y0", pubHex: "00".repeat(32), pubB64: edKeyOf("00".repeat(32)), isEdPub: false, why: "y = 0, x = sqrt(-1): order 4" },
  { name: "order-4-y0-negated", pubHex: "00".repeat(31) + "80", pubB64: edKeyOf("00".repeat(31) + "80"), isEdPub: false, why: "y = 0 with the sign bit set: the other order-4 point" },
  { name: "order-8-a", pubHex: "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", pubB64: edKeyOf("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"), isEdPub: false, why: "order 8" },
  { name: "order-8-b", pubHex: "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa", pubB64: edKeyOf("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"), isEdPub: false, why: "order 8" },
  { name: "order-8-c", pubHex: "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", pubB64: edKeyOf("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"), isEdPub: false, why: "order 8" },
  { name: "order-8-d", pubHex: "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85", pubB64: edKeyOf("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"), isEdPub: false, why: "order 8" },
  { name: "non-canonical-y-eq-p", pubHex: "ed" + "ff".repeat(30) + "7f", pubB64: edKeyOf("ed" + "ff".repeat(30) + "7f"), isEdPub: false, why: "y = p: not reduced (RFC 8032 §5.1.3 requires y < p)" },
  { name: "non-canonical-all-ff", pubHex: "ff".repeat(32), pubB64: edKeyOf("ff".repeat(32)), isEdPub: false, why: "y = 2^255-1 >= p with the sign bit set: not reduced" },
  { name: "x0-with-sign-bit", pubHex: "ec" + "ff".repeat(30) + "ff", pubB64: edKeyOf("ec" + "ff".repeat(30) + "ff"), isEdPub: false, why: "y = -1 gives x = 0, and x = 0 with the sign bit set is not a valid encoding" },
  { name: "wrong-length-31", pubHex: RFC8032_PUB.slice(0, 62), pubB64: edKeyOf(RFC8032_PUB.slice(0, 62)), isEdPub: false, why: "31 bytes" },
  { name: "wrong-length-33", pubHex: RFC8032_PUB + "00", pubB64: edKeyOf(RFC8032_PUB + "00"), isEdPub: false, why: "33 bytes" },
  { name: "spki-der", pubHex: "302a300506032b6570032100" + RFC8032_PUB, pubB64: edKeyOf("302a300506032b6570032100" + RFC8032_PUB), isEdPub: false, why: "SPKI/DER wrapping (44 bytes): v0.2 keys are RAW" },
  { name: "base64url-of-valid-key", pubHex: b64ToHex(n1ed.pubB64), pubB64: n1ed.pubB64.replace(/\+/g, "-").replace(/\//g, "_"), isEdPub: /[+/]/.test(n1ed.pubB64) ? false : true, why: /[+/]/.test(n1ed.pubB64) ? "base64url alphabet is not strict base64" : "(this seeded key happens to contain no '+' or '/', so the text is unchanged and valid)" },
];
for (const it of ED_PUB_VALIDITY) expect(isEdPub(it.pubB64) === it.isEdPub, `isEdPub(${it.name}) should be ${it.isEdPub}`);
const KEYS = {
  vector: "keys", pcmc: "v0.2", spec: ["§1.6 raw key encodings", "§5.1 recipient key = ML-KEM-768 pub || X25519 pub"],
  note: "Every key derives from the seed shown (sha256 of a label, see VECTORS.md). Ed25519 seeds are RFC 8032 private keys; ML-DSA-65 seeds are the 32-byte xi of FIPS 204 Algorithm 1 (ML-DSA.KeyGen_internal); the ML-KEM-768 seed is d||z (64 bytes) of FIPS 203 Algorithm 16; the X25519 private key is the raw 32-byte scalar input of RFC 7748. Public keys are RAW bytes (no SPKI/DER) in strict base64.",
  proves: "that the reference derives these public keys from these seeds, and the fixed lengths of §1.6",
  doesNotProve: "anything about key quality: the seeds are PUBLIC test constants and must never be used for real keys",
  ed25519: [
    { name: "rfc8032-test1", alg: "ed25519", seedHex: RFC8032_SEED, pubHex: RFC8032_PUB, pubB64: rfcKp.pubB64, pubLen: 32, signatureOfEmptyMessageHex: RFC8032_SIG_EMPTY, note: "RFC 8032 section 7.1 TEST 1: a published known answer independent of this project" },
    ...[trustRoot, orchestrator, worker, auditor, mallory, stranger, n1ed, n2ed, n3ed].map(edKeyItem),
  ],
  mldsa65: [mlKeyItem("n1-epoch-1", ep1.pubB64, "ml-dsa-65/n1-epoch-1"), mlKeyItem("n1-epoch-2", ep2.pubB64, "ml-dsa-65/n1-epoch-2"), mlKeyItem("n1-epoch-3-never-used", ep3.pubB64, "ml-dsa-65/n1-epoch-3-never-used"),
    mlKeyItem("n2-epoch-1", n2ep1.pubB64, "ml-dsa-65/n2-epoch-1"), mlKeyItem("n3-epoch-1", n3ep1.pubB64, "ml-dsa-65/n3-epoch-1"),
    ...witnesses.map((w) => mlKeyItem(`witness-${w.id}`, w.pubB64, `ml-dsa-65/witness-${w.id}`))],
  sealRecipient: { name: "seal-recipient", alg: "ml-kem-768+x25519", mlkemSeedHex: hex(RECIP_MLKEM_SEED), xPrivHex: hex(RECIP_X_PRIV), mlkemPubHex: hex(recipMlkemPub), mlkemPubLen: SEAL_LEN.mlkemPub, xPubHex: hex(recipXPub), xPubLen: SEAL_LEN.xPub, pubB64: recipient.pubB64, pubLen: SEAL_LEN.mlkemPub + SEAL_LEN.xPub, note: "pubB64 = base64( mlkemPub || xPub ); verifiers split at byte 1184" },
  edPubValidity: { rule: "isEdPub(s): strict base64 of exactly 32 bytes that decode per RFC 8032 §5.1.3 (y < p, on the curve, not x = 0 with the sign bit set) to a point whose order does not divide 8 (§1.6; red-team L9-F1)", note: "cryptography/OpenSSL accept small-order public keys, so a verifier MUST implement this check itself; a signature under such a key must never verify", items: ED_PUB_VALIDITY },
};
// =============================================================================
// log-vector-1 — node n1: 9 entries, 4 anchors over 2 epochs (A2 closes epoch 1), 3 witnesses k=2
// (w3 misses A2 and catches up at A3), GRANT chain of depth 3 + REVOKE after an anchor; node n2:
// a second honest node in the same run cosigned by the same witnesses (false-attribution surface).
// =============================================================================
const G = (node, fields, priv) => makeGrant({ run: node.run, nodeId: node.nodeId, ...fields }, priv);
const pinsN1base = basePins("n1", n1ed, { "1": ep1.pubB64 });
const n1 = makeNode("n1", RUN, { pins: pinsN1base, ed: n1ed }); // append policy ON: the honest log carries no ignored/void/unattributed record
n1.append("CLAIM", { claimId: "c1", text: "hello" });
n1.append("GRANT", G(n1, { capId: "cap-root", parentCapId: null, issuer: "trust-root", toAgent: "orchestrator", resource: "*", scopes: ["read", "deploy"] }, trustRoot.priv));
n1.append("GRANT", G(n1, { capId: "cap-team1", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "worker", resource: "mesh/team1", scopes: ["read", "deploy"] }, orchestrator.priv));
const NON_ASCII_CLAIM = { claimId: "c2", text: `h${EACUTE}llo ${GRIN} ${U(0x2014)} U+2028:${LS} U+007F:${DEL} pipe:|`, ctrl: U(0x1f), zero: U(0) };
n1.append("CLAIM", NON_ASCII_CLAIM);
const A1 = makeAnchor(n1, { epoch: 1, epochKp: ep1, witnesses, k: 2, deterministic: true });                                 // seq 4, epoch 1, open
{ // §3.2 says `tofu` defaults to false: a witness built with defaults must refuse a first-sight request without trustOrigin.
  const probe = makeWitness("probe", { seed: seedBytes("ml-dsa-65/witness-probe"), deterministic: true });
  const r = probe.cosign({ cstr: A1.cstr, nodeEdSig: A1.nodeEdSig, nodeMldsaSig: A1.nodeMldsaSig }, clone(n1.entries.slice(0, 4)), []);
  if (r.ok) divergences.push({ where: "makeWitness(id, opts) default for `tofu`", spec: "§3.2 / §0.3 L5-W1: `tofu? = false` — without trustOrigin the witness refuses `no configured trust for this (run, nodeId): trustOrigin() first`", code: "makeWitness(id, { ..., tofu = true }): a default-built witness cosigned a first-sight request with no configured trust (TOFU squat surface open by default)" });
  else expect(/no configured trust/.test(r.why), "probe witness refusal text: " + r.why);
}
n1.append("GRANT", G(n1, { capId: "cap-team1-ro", parentCapId: "cap-team1", issuer: "worker", toAgent: "auditor", resource: "mesh/team1/logs", scopes: ["read"] }, worker.priv));
n1.append("CLAIM", { claimId: "c3", note: "a|b|c" });
const A2 = makeAnchor(n1, { epoch: 1, epochKp: ep1, witnesses: [w1, w2], k: 2, rotateTo: ep2, deterministic: true });        // seq 6, CLOSES epoch 1; w3 offline
n1.append("REVOKE", makeRevoke({ run: RUN, nodeId: "n1", capId: "cap-team1", revoker: "orchestrator" }, orchestrator.priv)); // kills cap-team1 and cap-team1-ro
n1.append("GRANT", G(n1, { capId: "cap-team10", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "worker", resource: "mesh/team10", scopes: ["read"] }, orchestrator.priv));
const A3 = makeAnchor(n1, { epoch: 2, epochKp: ep2, witnesses, k: 2, deterministic: true });                                 // seq 8, epoch 2; w3 catches up through A2
n1.append("CLAIM", { claimId: "c4" });
const A4 = makeAnchor(n1, { epoch: 2, epochKp: ep2, witnesses, k: 2, deterministic: true });                                 // seq 9, epoch 2
const E1 = clone(n1.entries), AN1 = clone(n1.anchors);
expect(E1.length === 9 && AN1.length === 4, "n1 shape");
expect(A2.witnessSigs.map((w) => w.id).join() === "w1,w2" && A3.witnessSigs.map((w) => w.id).join() === "w1,w2,w3", "A2 two witnesses, A3 three after catch-up");
const pinsN1 = { ...clone(pinsN1base), minEpoch: 2, knownHead: { seq: 9, headHash: E1[8].hashHex } };
const r1 = verifyLog(E1, AN1, pinsN1);
expect(r1.ok && r1.epoch === 2 && r1.head.seq === 9 && r1.pendingRotation === false && r1.lastAnchorHash === anchorHash(A4.cstr), "n1 verifies: " + JSON.stringify(r1.why));
const n2 = makeNode("n2", RUN, { ed: n2ed });
n2.append("CLAIM", { claimId: "x" }); n2.append("CLAIM", { claimId: "y" });
makeAnchor(n2, { epoch: 1, epochKp: n2ep1, witnesses, k: 2, deterministic: true });
const E2 = clone(n2.entries), AN2 = clone(n2.anchors);
const pinsN2 = { ...basePins("n2", n2ed, { "1": n2ep1.pubB64 }), knownHead: { seq: 2, headHash: E2[1].hashHex } };
const r2 = verifyLog(E2, AN2, pinsN2);
expect(r2.ok && r2.epoch === 1, "n2 verifies");

// ---------- alternative artefacts signed with the REAL keys (adversary model: node + epoch + witness keys held) ----------
function signedEntry(ed, run, node, prevHash, seq, type, body) {
  const bodyJson = jcs(body), hashHex = sha256(entryPreimage(run, node, prevHash, seq, type, bodyJson));
  return { v: VERSION, seq, run, node, type, bodyJson, prevHash, hashHex, edSig: edSign(ed.priv, TAG.entrySig + hashHex) };
}
function signedAnchor({ ed = n1ed, epochKp, run = RUN, nodeId = "n1", epoch, seq, headHash, prevAnchorHash, next = null, signers = witnesses }) {
  const cstr = jcs(buildCommitting({ run, nodeId, edPub: ed.pubB64, mldsaPub: epochKp.pubB64, epoch, seq, headHash, prevAnchorHash, nextEpochKeyHash: next }));
  return { cstr, nodeEdSig: edSign(ed.priv, TAG.anchorEd + cstr), nodeMldsaSig: mldsaSign(epochKp.sk, TAG.anchorNode + cstr, { deterministic: true }), witnessSigs: signers.map((w) => ({ id: w.id, sigB64: witnessSign(w.kp, cstr, { deterministic: true }) })) };
}
const altE9 = [...clone(E1.slice(0, 8)), signedEntry(n1ed, RUN, "n1", E1[7].hashHex, 9, "CLAIM", { claimId: "rewritten" })];
const A4alt = signedAnchor({ epochKp: ep2, epoch: 2, seq: 9, headHash: altE9[8].hashHex, prevAnchorHash: anchorHash(A3.cstr), signers: [w1, w2] });
const e5alt = signedEntry(n1ed, RUN, "n1", E1[3].hashHex, 5, "CLAIM", { claimId: "alt5" });
const altE6 = [...clone(E1.slice(0, 4)), e5alt, signedEntry(n1ed, RUN, "n1", e5alt.hashHex, 6, "CLAIM", { claimId: "alt6" })];
const Balt = signedAnchor({ epochKp: ep1, epoch: 1, seq: 6, headHash: altE6[5].hashHex, prevAnchorHash: anchorHash(A1.cstr) });
const A2wrongCommit = signedAnchor({ epochKp: ep1, epoch: 1, seq: 6, headHash: E1[5].hashHex, prevAnchorHash: anchorHash(A1.cstr), next: nextEpochKeyHash(ep3.pubB64) });
const A2noCommit = signedAnchor({ epochKp: ep1, epoch: 1, seq: 6, headHash: E1[5].hashHex, prevAnchorHash: anchorHash(A1.cstr) });
const A3sameEpoch = signedAnchor({ epochKp: ep1, epoch: 1, seq: 8, headHash: E1[7].hashHex, prevAnchorHash: anchorHash(A2.cstr) });
const A3skip = signedAnchor({ epochKp: ep3, epoch: 3, seq: 8, headHash: E1[7].hashHex, prevAnchorHash: anchorHash(A2.cstr) });
const A4notBound = signedAnchor({ epochKp: ep2, epoch: 2, seq: 9, headHash: E1[7].hashHex, prevAnchorHash: anchorHash(A3.cstr) });
const A4seqRepeat = signedAnchor({ epochKp: ep2, epoch: 2, seq: 8, headHash: E1[7].hashHex, prevAnchorHash: anchorHash(A3.cstr) });
const A4beyond = signedAnchor({ epochKp: ep2, epoch: 2, seq: 10, headHash: E1[8].hashHex, prevAnchorHash: anchorHash(A3.cstr) });
const A5sameSeq = signedAnchor({ epochKp: ep2, epoch: 2, seq: 9, headHash: E1[8].hashHex, prevAnchorHash: anchorHash(A4.cstr) }); // chains from A4 but does not advance
const A4altBadNodeSig = { ...clone(A4alt), nodeMldsaSig: A4.nodeMldsaSig };
const A2commitEp1 = signedAnchor({ epochKp: ep1, epoch: 1, seq: 6, headHash: E1[5].hashHex, prevAnchorHash: anchorHash(A1.cstr), next: nextEpochKeyHash(ep1.pubB64) });
const A4commitEp1 = signedAnchor({ epochKp: ep2, epoch: 2, seq: 9, headHash: E1[8].hashHex, prevAnchorHash: anchorHash(A3.cstr), next: nextEpochKeyHash(ep1.pubB64) });
const A4commitEp3 = signedAnchor({ epochKp: ep2, epoch: 2, seq: 9, headHash: E1[8].hashHex, prevAnchorHash: anchorHash(A3.cstr), next: nextEpochKeyHash(ep3.pubB64) });
// a PARALLEL genesis-rooted anchor chain over the SAME entries (different rotation point): detector case "both tests always applied" (red-team L4-1)
const P1 = signedAnchor({ epochKp: ep1, epoch: 1, seq: 4, headHash: E1[3].hashHex, prevAnchorHash: genesisAnchor(RUN, "n1"), next: nextEpochKeyHash(ep2.pubB64) });
const P2 = signedAnchor({ epochKp: ep2, epoch: 2, seq: 8, headHash: E1[7].hashHex, prevAnchorHash: anchorHash(P1.cstr) });
expect(verifyLog(altE9, [A1, A2, A3, A4alt], pinsN1base).ok, "the epoch-2 fork is accepted by a STATELESS verifier (inside the model)");
expect(/^fork: entry @9/.test(verifyLog(altE9, [A1, A2, A3, A4alt], pinsN1).why[0]), "…and refused under knownHead");

// =============================================================================
// entry-hash.json — §1.4 / §2.1 preimage, hash and deterministic Ed25519 signature
// =============================================================================
const entryItem = (name, e, keyLabel, note) => {
  const preimage = entryPreimage(e.run, e.node, e.prevHash, e.seq, e.type, e.bodyJson);
  expect(sha256(preimage) === e.hashHex, name + " hash");
  return { name, run: e.run, node: e.node, seq: e.seq, type: e.type, prevHash: e.prevHash, bodyJson: e.bodyJson, preimage, preimageUtf8Hex: hex(utf8(preimage)), hashHex: e.hashHex, edSigMessage: TAG.entrySig + e.hashHex, nodeEdSeedLabel: keyLabel, nodeEdSeedHex: seedHexOf(keyLabel), nodeEdPubB64: keyLabel === "ed25519/node-n1" ? n1ed.pubB64 : stranger.pubB64, edSig: e.edSig, ...(note ? { note } : {}) };
};
const synthetic = signedEntry(stranger, "r", "n", genesisEntry("r", "n"), 1, "CLAIM", { a: "|", z: "GENESIS::r::n|2|CLAIM" });
const ENTRY_HASH = {
  vector: "entry-hash", pcmc: "v0.2", spec: ["§1.4 tags", "§1.6 genesis literal", "§2.1 entries"],
  rules: { preimage: "PCMC/v2/entry|<run>|<nodeId>|<prevHash>|<seq>|<type>|<bodyJson>", hashHex: "lowercase hex sha256 over the UTF-8 bytes of the preimage", edSig: "Ed25519 over utf8('PCMC/v2/entry-sig|' + hashHex), raw 64-byte signature in strict base64", genesisPrevHash: "GENESIS::<run>::<nodeId>" },
  proves: "the exact preimage bytes (ASCII, non-ASCII, '|' inside bodyJson), the hash and the deterministic Ed25519 signature for entries a clean-room implementation can recompute",
  doesNotProve: "chain or anchor validity (see log-vector-1)",
  items: [
    entryItem("genesis-ascii", E1[0], "ed25519/node-n1", "seq 1: prevHash is the genesis literal"),
    entryItem("non-ascii-body", E1[3], "ed25519/node-n1", "bodyJson holds raw UTF-8 (e-acute, U+1F600, U+2014, U+2028, U+007F) plus escaped U+001F and U+0000; the hash is over UTF-8 bytes"),
    entryItem("pipe-in-body", E1[5], "ed25519/node-n1", "'|' inside bodyJson is harmless: bodyJson is the LAST preimage field and every earlier field has a fixed alphabet"),
    entryItem("revoke-entry", E1[6], "ed25519/node-n1"),
    entryItem("synthetic-genesis-lookalike-body", synthetic, "ed25519/stranger", "body text that imitates a genesis literal and extra '|' separators cannot shift field boundaries"),
  ],
};

// =============================================================================
// anchor-hash.json — §2.2/§2.3 anchor identity and §1.6 rotation commitment
// =============================================================================
const ANCHOR_HASH = {
  vector: "anchor-hash", pcmc: "v0.2", spec: ["§1.4", "§1.6", "§2.2", "§2.3", "§2.6"],
  rules: { anchorHash: "lowercase hex sha256( utf8('PCMC/v2/anchor|' + cstr) ); witness signatures are NOT part of it", prevAnchorHash: "anchorHash of the previous anchor's cstr, or 'GENESIS-ANCHOR::<run>::<nodeId>' for the first anchor", nextEpochKeyHash: "lowercase hex sha256( utf8('PCMC/v2/next-epoch-key|') || raw 1952-byte ML-DSA-65 public key ); JSON null on every anchor that does not close its epoch" },
  proves: "the byte-level hash inputs for the anchor chain and for rotation commitments",
  doesNotProve: "signature validity (log-vector-1 does)",
  genesisAnchor: genesisAnchor(RUN, "n1"),
  anchors: ["A1", "A2", "A3", "A4"].map((name, i) => ({ name, cstr: AN1[i].cstr, anchorHash: anchorHash(AN1[i].cstr), prevAnchorHashInCstr: JSON.parse(AN1[i].cstr).prevAnchorHash, prevAnchorHashEquals: i === 0 ? "genesisAnchor" : `anchorHash of A${i}` })),
  commitments: [
    { mldsaPubB64: ep2.pubB64, mldsaPubSha256: sha256hex(ub64Strict(ep2.pubB64)), nextEpochKeyHash: nextEpochKeyHash(ep2.pubB64), appearsIn: "A2.cstr (the closing anchor of epoch 1); A3/A4 carry this key as mldsaPub" },
    { mldsaPubB64: ep3.pubB64, mldsaPubSha256: sha256hex(ub64Strict(ep3.pubB64)), nextEpochKeyHash: nextEpochKeyHash(ep3.pubB64), appearsIn: "mutations.json A2wrongCommit (a commitment to a key the chain never uses)" },
  ],
};
expect(JSON.parse(AN1[1].cstr).nextEpochKeyHash === nextEpochKeyHash(ep2.pubB64), "A2 commits to ep2");
expect(JSON.parse(AN1[2].cstr).prevAnchorHash === anchorHash(AN1[1].cstr), "A3 chains from A2");
for (const [i, a] of AN1.entries()) expect(JSON.parse(a.cstr).nextEpochKeyHash === (i === 1 ? nextEpochKeyHash(ep2.pubB64) : null), `nextEpochKeyHash null except on A2 (A${i + 1})`);

// =============================================================================
// mutations.json — one mutation per rule of §2.1 / §2.4 / §2.5 / §2.6 (+ positive controls)
// Op forms (applied to the n1 value of the named file; checkers deep-copy first):
//   {op:"set", target, path, value}  {op:"delete", target, path}  {op:"insert", target, path, value}  {op:"truncate", target, length}
//   {op:"replaceText", target, path, find, replace}       first occurrence inside the STRING at path
//   {op:"fileText", file, find, replace, occurrence, occurrencesInFile}   on the JSON FILE TEXT (then parse) — MAY-differ cases
// =============================================================================
const B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
function setPadBits(s) { // same decoded bytes under a lenient decoder; rejected by the strict rule
  const pad = s.endsWith("==") ? 2 : s.endsWith("=") ? 1 : 0; expect(pad > 0, "setPadBits needs padding");
  const i = s.length - pad - 1, v = B64_ALPHABET.indexOf(s[i]);
  const out = s.slice(0, i) + B64_ALPHABET[v | 1] + s.slice(i + 1);
  expect(ub64Strict(out) === null && Buffer.from(out, "base64").equals(Buffer.from(s, "base64")), "setPadBits: lenient-equal, strict-rejected");
  return out;
}
const urlsafe = (s) => { expect(/[+/]/.test(s), "urlsafe needs a '+' or '/'"); return s.replace(/\+/g, "-").replace(/\//g, "_"); };
const spki = (rawB64) => Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(ub64Strict(rawB64))]).toString("base64");
const rx = (exact) => "^" + exact.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "$";
const urlsafeEntryIdx = E1.findIndex((e) => /[+/]/.test(e.edSig));
expect(urlsafeEntryIdx >= 0, "an entry signature with '+' or '/' exists");
const MUTATIONS = [];
const bad = (why) => ({ ok: false, whyRegex: rx(why) });
const OK = { ok: true };
const mut = (id, title, ops, expected, exercises, note) => MUTATIONS.push({ id, title, ops, expected, exercises, ...(note ? { note } : {}) });
const S = (target, path, value) => ({ op: "set", target, path, value }), D = (target, path) => ({ op: "delete", target, path }), I = (target, path, value) => ({ op: "insert", target, path, value });
const T = (target, length) => ({ op: "truncate", target, length }), RT = (target, path, find, replace) => ({ op: "replaceText", target, path, find, replace });
const wsig = (anchor, i) => clone(anchor.witnessSigs[i]);
// positive controls
mut("M01", "baseline: the published log verifies", [], OK, "§2.4");
mut("M02", "epoch-2 key additionally pinned", [S("pins", ".epochPubs.2", ep2.pubB64)], OK, "§2.5/§2.6 (pin must equal the committed key)");
mut("M03", "stateless verifier (minEpoch 1, knownHead null)", [S("pins", ".minEpoch", 1), S("pins", ".knownHead", null)], OK, "§2.5");
mut("M04", "witnessSigs order is irrelevant", [S("anchors", "[0].witnessSigs", [wsig(A1, 2), wsig(A1, 0), wsig(A1, 1)])], OK, "§2.2");
mut("M05", "a malformed witnessSig element within the length bound is SKIPPED, not an error", [I("anchors", "[1].witnessSigs[2]", { witnessId: "w3", sig: "x" })], OK, "§2.2");
mut("M05b", "more witnessSigs elements than pinned witnesses", [I("anchors", "[0].witnessSigs[3]", { id: "zz", sigB64: "AA==" })], bad("anchor bad: too many witness signatures (4 > 3)"), "§2.2 / §1.7 step 6 / red-team L2-01");
mut("M06", "duplicate witness element counts once; quorum still met (w1,w1,w2)", [S("anchors", "[0].witnessSigs", [wsig(A1, 0), wsig(A1, 0), wsig(A1, 1)])], OK, "§2.2");
mut("M06b", "only the FIRST element per id is examined: a bad first w1 element is not rescued by a valid later one", [S("anchors", "[0].witnessSigs", [{ id: "w1", sigB64: wsig(A1, 1).sigB64 }, wsig(A1, 0), wsig(A1, 1)])], bad("anchor bad: witness quorum 1/2"), "§2.2 / §1.7 step 6");
mut("M07", "duplicate witness id does NOT reach quorum (w1,w1)", [S("anchors", "[0].witnessSigs", [wsig(A1, 0), wsig(A1, 0)])], bad("anchor bad: witness quorum 1/2"), "§2.2 / R20");
mut("M08", "quorum k-1: one of A2's two signatures removed", [D("anchors", "[1].witnessSigs[1]")], bad("anchor bad: witness quorum 1/2"), "§2.2");
mut("M09", "pins k=3: A2 (two witnesses) no longer reaches quorum", [S("pins", ".k", 3)], bad("anchor bad: witness quorum 2/3"), "§2.5");
mut("M10", "pins k=1 violates quorum intersection", [S("pins", ".k", 1)], bad("pins: quorum intersection violated (2k=2 <= n=3)"), "§2.5 / R4");
mut("M11", "pins k=4 > n", [S("pins", ".k", 4)], bad("pins: bad k"), "§2.5");
mut("M12", "same witness key under two ids", [S("pins", ".witnessPubs.w3", w1.pubB64)], bad("pins: duplicate witness keys"), "§2.5 / R20");
mut("M13", "SPKI-encoded nodeEdPub in pins", [S("pins", ".nodeEdPub", spki(n1ed.pubB64))], bad("pins: bad nodeEdPub"), "§1.6 raw keys / D14");
mut("M13b", "small-order nodeEdPub (the identity point) in pins", [S("pins", ".nodeEdPub", edKeyOf("01" + "00".repeat(31)))], bad("pins: bad nodeEdPub"), "§1.6 isEdPub / red-team L9-F1");
mut("M13c", "small-order trustRootPub (order 8) in pins", [S("pins", ".trustRootPub", edKeyOf("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"))], bad("pins: bad trustRootPub"), "§1.6 isEdPub");
mut("M13d", "non-canonical nodeEdPub (y >= p) in pins", [S("pins", ".nodeEdPub", edKeyOf("ff".repeat(32)))], bad("pins: bad nodeEdPub"), "§1.6 isEdPub (RFC 8032 §5.1.3)");
mut("M13e", "small-order agent key (order 4) in pins", [S("pins", ".agentPubs.mallory", edKeyOf("00".repeat(32)))], bad("pins: bad agentPubs"), "§1.6 isEdPub");
mut("M14", "epochPubs keys not contiguous", [S("pins", ".epochPubs", { "1": ep1.pubB64, "3": ep2.pubB64 })], bad('pins: epochPubs keys must be exactly "1".."N" with 1952-byte keys'), "§2.5 / D16");
mut("M15", "duplicate epoch keys", [S("pins", ".epochPubs", { "1": ep1.pubB64, "2": ep1.pubB64 })], bad("pins: duplicate epoch keys"), "§2.5");
mut("M16", "witness key equals an epoch key", [S("pins", ".witnessPubs.w1", ep1.pubB64)], bad("pins: witness key equals an epoch key"), "§2.5");
mut("M17", "trust-root as an agentPubs key", [S("pins", ".agentPubs.trust-root", stranger.pubB64)], bad("pins: bad agentPubs"), "§1.3 reserved name");
mut("M18", "agent key equal to the trust root key", [S("pins", ".agentPubs.worker", trustRoot.pubB64)], bad("pins: agent keys must be distinct and differ from the trust root"), "§2.5");
mut("M19", "knownHead.seq 0", [S("pins", ".knownHead", { seq: 0, headHash: E1[8].hashHex })], bad("pins: bad knownHead"), "§1.3 strict integer");
mut("M20", "minEpoch 2^53 (not a strict integer)", [S("pins", ".minEpoch", 9007199254740992)], bad("pins: bad minEpoch"), "§1.3 strict integer");
mut("M21", "extra member in pins", [S("pins", ".comment", "x")], bad("pins: schema/version"), "§1.5 closed schema");
mut("M22", "pins v=1", [S("pins", ".v", 1)], bad("pins: schema/version"), "§2.5");
mut("M23", "pinned epoch-2 key differs from the committed key", [S("pins", ".epochPubs.2", ep3.pubB64)], bad("anchor bad: epoch 2 key does not match pin"), "§2.6 / D2");
// entries
mut("M24", "no entries", [S("entries", "", [])], bad("no entries"), "§2.4 / R10");
mut("M25", "no anchors", [S("anchors", "", [])], bad("no anchors"), "§2.4 / R10");
mut("M26", "extra member `body` on an entry", [S("entries", "[0].body", { claimId: "c1", text: "hello" })], bad("entry @1 schema"), "§1.5 / D19");
mut("M27", "entry v=1", [S("entries", "[0].v", 1)], bad("entry @1 bad version"), "§2.1");
mut("M28", "entry seq 2 at position 1", [S("entries", "[0].seq", 2)], bad("entry seq 2 expected 1"), "§2.1");
mut("M28b", "dropped entry (entries[1] deleted): the entry now at position 1 carries seq 3", [D("entries", "[1]")], bad("entry seq 3 expected 2"), "§2.1 / P1 (vectors critic: entries were only edited and truncated, never dropped)");
mut("M28c", "duplicated entry (a copy of entries[0] inserted at position 1)", [I("entries", "[1]", E1[0])], bad("entry seq 1 expected 2"), "§2.1 / P1 (vectors critic: entries were never duplicated)");
mut("M29", "entry run differs from pins", [S("entries", "[0].run", "other-run")], bad("entry @1 run/node mismatch"), "§2.1 / R9");
mut("M30", "entry type lowercase", [S("entries", "[0].type", "claim")], bad("entry @1 bad type"), "§2.1");
mut("M31", "prevHash break at seq 2", [S("entries", "[1].prevHash", "0".repeat(64))], bad("chain break @2 (prevHash)"), "§2.1 / P1");
mut("M32", "bodyJson with whitespace (not canonical)", [S("entries", "[0].bodyJson", '{"claimId":"c1", "text":"hello"}')], bad("entry @1 bodyJson not canonical JSON object"), "§1.1");
mut("M33", "non-ASCII bodyJson re-escaped (\\u00e9 instead of the raw character): not canonical", [RT("entries", "[3].bodyJson", EACUTE, E("00e9"))], bad("entry @4 bodyJson not canonical JSON object"), "§1.1 / R11");
mut("M34", "hashHex uppercase", [S("entries", "[1].hashHex", E1[1].hashHex.toUpperCase())], bad("chain break @2 (hash)"), "§1.3 lowercase hex");
mut("M35", "hashHex tampered (last nibble)", [S("entries", "[0].hashHex", E1[0].hashHex.slice(0, 63) + (E1[0].hashHex.endsWith("0") ? "1" : "0"))], bad("chain break @1 (hash)"), "§2.1 / P1");
mut("M36", "pad-bit flip in edSig (same bytes under a lenient decoder)", [S("entries", "[0].edSig", setPadBits(E1[0].edSig))], bad("ed sig bad @1"), "§1.2 / R12");
mut("M37", "base64url edSig", [S("entries", `[${urlsafeEntryIdx}].edSig`, urlsafe(E1[urlsafeEntryIdx].edSig))], bad(`ed sig bad @${urlsafeEntryIdx + 1}`), "§1.2 / R12");
mut("M38", "valid signature on the wrong message", [S("entries", "[0].edSig", E1[1].edSig)], bad("ed sig bad @1"), "§2.1 / P2");
mut("M39", "seq written as 1.0 in the JSON TEXT", [{ op: "fileText", file: "entries", find: '"seq": 1,', replace: '"seq": 1.0,', occurrence: 1, occurrencesInFile: 2 }],
  { mayDiffer: true, node: OK, strictText: { ok: false, whyRegex: "^entry seq .+ expected 1$" }, note: "§1.1: a JavaScript verifier receiving the PARSED object sees the integer 1 and MAY accept; a verifier that parses the text strictly sees a non-integer literal and rejects. Both are conformant; the text is not canonical." }, "§1.1 MAY differ");
mut("M40", "k written as 2.0 in the pins TEXT", [{ op: "fileText", file: "pins", find: '"k": 2,', replace: '"k": 2.0,', occurrence: 1, occurrencesInFile: 2 }],
  { mayDiffer: true, node: OK, strictText: { ok: false, whyRegex: "^pins: bad k$" }, note: "same MAY-differ semantics as M39" }, "§1.1 MAY differ");
// anchors
mut("M41", "extra member on an anchor", [S("anchors", "[0].note", "x")], bad("anchor bad: anchor schema"), "§1.5");
mut("M42", "cstr with whitespace", [RT("anchors", "[0].cstr", ',"edPub"', ', "edPub"')], bad("anchor bad: committing not canonical / schema"), "§1.1 / §2.2");
mut("M43", "SPKI-encoded edPub inside cstr", [RT("anchors", "[0].cstr", n1ed.pubB64, spki(n1ed.pubB64))], bad("anchor bad: bad edPub"), "§1.6 / D14");
mut("M43b", "small-order edPub inside cstr (structurally a 32-byte key)", [RT("anchors", "[0].cstr", n1ed.pubB64, edKeyOf("ec" + "ff".repeat(30) + "7f"))], bad("anchor bad: bad edPub"), "§1.6 isEdPub / §2.2");
mut("M44", "algSet downgrade inside cstr", [RT("anchors", "[0].cstr", '"algSet":["ed25519","ml-dsa-65"]', '"algSet":["ed25519"]')], bad("anchor bad: algset downgrade"), "§2.2");
mut("M45", "cstr v=1", [RT("anchors", "[0].cstr", '"v":2', '"v":1')], bad("anchor bad: bad version"), "§2.2");
mut("M46", "genesis-anchor literal of another node", [RT("anchors", "[0].cstr", genesisAnchor(RUN, "n1"), genesisAnchor(RUN, "n2"))], bad("anchor bad: bad prevAnchorHash"), "§2.2 / §1.6");
mut("M47", "cstr nodeId of another node (chain hash intact)", [RT("anchors", "[2].cstr", '"nodeId":"n1"', '"nodeId":"n2"')], bad("anchor bad: anchor run/nodeId mismatch"), "§1.7 step 3");
mut("M48", "cstr edPub of another node", [RT("anchors", "[2].cstr", n1ed.pubB64, n2ed.pubB64)], bad("anchor bad: node key mismatch"), "§1.7 step 3");
mut("M49", "same-epoch anchor under a different ML-DSA key", [RT("anchors", "[3].cstr", ep2.pubB64, ep3.pubB64)], bad("anchor bad: epoch key mismatch"), "§2.6");
mut("M50", "headHash tampered inside cstr: structural checks pass, the node Ed25519 signature fails", [RT("anchors", "[0].cstr", E1[3].hashHex, E1[3].hashHex.slice(0, 63) + (E1[3].hashHex.endsWith("0") ? "1" : "0"))], bad("anchor bad: ed sig bad"), "§1.7 step 5");
mut("M51", "node Ed25519 signature from another anchor", [S("anchors", "[0].nodeEdSig", A2.nodeEdSig)], bad("anchor bad: ed sig bad"), "§1.7 step 5");
mut("M52", "node ML-DSA signature from another anchor", [S("anchors", "[0].nodeMldsaSig", A2.nodeMldsaSig)], bad("anchor bad: mldsa sig bad"), "§1.7 step 5 (ML-DSA)");
mut("M53", "witness signature re-labelled under another witness id", [S("anchors", "[1].witnessSigs[0].id", "w3")], bad("anchor bad: witness quorum 1/2"), "§2.2 (ML-DSA)");
mut("M54", "base64url witness signature", [S("anchors", "[1].witnessSigs[0].sigB64", urlsafe(A2.witnessSigs[0].sigB64))], bad("anchor bad: witness quorum 1/2"), "§1.2 (ML-DSA)");
mut("M55", "unknown witness id: skipped, quorum still met by the other two", [S("anchors", "[0].witnessSigs[0].id", "w9")], OK, "§2.2");
mut("M56", "dropped middle (non-closing) anchor A3", [D("anchors", "[2]")], bad("anchor bad: anchor chain break"), "§2.3");
mut("M57", "dropped closing anchor A2", [D("anchors", "[1]")], bad("anchor bad: epoch 2 started without a rotation commitment"), "§2.6 / D1");
mut("M58", "REVIEW ATTACK shape: A2 re-signed WITHOUT a commitment, then epoch 2", [S("anchors", "[1]", A2noCommit)], bad("anchor bad: epoch 2 started without a rotation commitment"), "§2.6 / D1");
mut("M59", "A2 re-signed with a commitment to a DIFFERENT key", [S("anchors", "[1]", A2wrongCommit)], bad("anchor bad: epoch 2 key does not match the rotation commitment"), "§2.6");
mut("M59b", "closing anchor commits to the key the log is already using (epoch 1 -> 'epoch 2' with the same key)", [S("anchors", "[1]", A2commitEp1)], bad("anchor bad: rotation commitment to a key this log already used"), "§2.6 key reuse / red-team L1-04");
mut("M59c", "epoch-2 closing anchor commits back to the epoch-1 key", [S("anchors", "[3]", A4commitEp1)], bad("anchor bad: rotation commitment to a key this log already used"), "§2.6 key reuse");
mut("M59d", "epoch-2 closing anchor commits to a FRESH key: accepted, log ends with a pending rotation", [S("anchors", "[3]", A4commitEp3)], OK, "§2.6 (positive control for M59b/M59c)");
mut("M60", "same-epoch anchor after the closing anchor", [S("anchors", "[2]", A3sameEpoch)], bad("anchor bad: epoch 1 is closed by a rotation commitment; expected epoch 2"), "§2.6 / D1");
mut("M61", "skipped epoch (signed epoch-3 anchor after epoch 1)", [S("anchors", "[2]", A3skip)], bad("anchor bad: epoch 3 after epoch 1 (skipped or decreased)"), "§2.6");
mut("M62", "skipped epoch by text edit of cstr: the epoch rule fires before any signature check", [RT("anchors", "[2].cstr", '"epoch":2', '"epoch":3')], bad("anchor bad: epoch 3 after epoch 1 (skipped or decreased)"), "§1.7 order");
mut("M63", "anchor headHash not equal to the entry at its seq", [S("anchors", "[3]", A4notBound)], bad("anchor not bound to entry @9"), "§2.3");
mut("M64", "anchor seq beyond the log", [S("anchors", "[3]", A4beyond)], bad("anchor not bound to entry @10"), "§2.3");
mut("M65", "anchor seq repeats the previous anchor's seq", [S("anchors", "[3]", A4seqRepeat)], bad("anchor seq not rising"), "§2.3");
mut("M66", "the same anchor twice: the duplicate's prevAnchorHash points at A3, not at itself, so the chain check fires first", [I("anchors", "[4]", clone(A4))], bad("anchor bad: anchor chain break"), "§2.3 / §1.7 order (chain before seq)");
mut("M66b", "a fifth anchor that chains correctly from A4 but repeats its seq", [I("anchors", "[4]", A5sameSeq)], bad("anchor seq not rising"), "§2.3");
mut("M67", "tail not anchored (A4 dropped)", [D("anchors", "[3]")], bad("tail not PQ-anchored: 1 past last anchor"), "§2.4 step 6");
mut("M68", "stale prefix ending at the epoch-1 closing anchor", [T("entries", 6), T("anchors", 2)], bad("stale: last anchor is epoch 1, verifier requires at least epoch 2"), "§2.5 minEpoch floor / R1");
mut("M69", "rollback: authentic epoch-2 prefix below knownHead", [T("entries", 8), T("anchors", 3)], bad("rollback: 8 entries, verifier has seen 9"), "§2.4 step 7 / R1 / P5");
mut("M70", "epoch-1 prefix, verifier at minEpoch 1 but with knownHead", [T("entries", 6), T("anchors", 2), S("pins", ".minEpoch", 1)], bad("rollback: 6 entries, verifier has seen 9"), "§2.4 step 7");
mut("M71", "epoch-1 prefix accepted by a verifier with NO state (documented residual)", [T("entries", 6), T("anchors", 2), S("pins", ".minEpoch", 1), S("pins", ".knownHead", null)], OK, "§7.2 residual");
mut("M72", "fork: entry 9 rewritten and re-anchored with the real keys, verifier remembers the honest head", [S("entries", "[8]", altE9[8]), S("anchors", "[3]", A4alt)], bad("fork: entry @9 differs from the head the verifier has seen"), "§2.4 step 7 / §2.6 compromise bound");
mut("M73", "the same fork accepted by a verifier with NO state (inside the model; detector.json attributes it)", [S("entries", "[8]", altE9[8]), S("anchors", "[3]", A4alt), S("pins", ".knownHead", null)], OK, "§7.2 residual / §3.4");
mut("M74", "fork anchor with a bad node ML-DSA signature", [S("entries", "[8]", altE9[8]), S("anchors", "[3]", A4altBadNodeSig), S("pins", ".knownHead", null)], bad("anchor bad: mldsa sig bad"), "§1.7 step 5 (ML-DSA)");

// ---- apply + assert every mutation against verifyLog (the checkers reuse this exact op semantics) ----
function parsePath(path) { const toks = []; const re = /\[(\d+)\]|\.([^.\[]+)/g; let m; let consumed = 0; while ((m = re.exec(path))) { expect(m.index === consumed, "path syntax: " + path); consumed = re.lastIndex; toks.push(m[1] !== undefined ? Number(m[1]) : m[2]); } expect(consumed === path.length, "path syntax: " + path); return toks; }
function applyOps(ops, texts) { // texts = { entries, anchors, pins } JSON file texts; returns the n1 views after mutation
  const t = { ...texts };
  for (const op of ops) if (op.op === "fileText") {
    const parts = t[op.file].split(op.find); expect(parts.length - 1 === op.occurrencesInFile, `fileText occurrences of ${op.find} in ${op.file}: ${parts.length - 1}`);
    let s = t[op.file], idx = -1; for (let n = 0; n < op.occurrence; n++) idx = s.indexOf(op.find, idx + 1); expect(idx >= 0, "fileText occurrence");
    t[op.file] = s.slice(0, idx) + op.replace + s.slice(idx + op.find.length);
  }
  const v = { entries: JSON.parse(t.entries).n1, anchors: JSON.parse(t.anchors).n1, pins: JSON.parse(t.pins).n1 };
  for (const op of ops) {
    if (op.op === "fileText") continue;
    if (op.op === "truncate") { v[op.target].length = op.length; continue; }
    const toks = parsePath(op.path);
    if (toks.length === 0) { expect(op.op === "set", "root path needs set"); v[op.target] = clone(op.value); continue; }
    let cur = v[op.target]; for (const k of toks.slice(0, -1)) cur = cur[k];
    const last = toks[toks.length - 1];
    if (op.op === "set") cur[last] = clone(op.value);
    else if (op.op === "delete") { if (Array.isArray(cur)) cur.splice(last, 1); else delete cur[last]; }
    else if (op.op === "insert") cur.splice(last, 0, clone(op.value));
    else if (op.op === "replaceText") { expect(typeof cur[last] === "string" && cur[last].includes(op.find), "replaceText target"); cur[last] = cur[last].replace(op.find, op.replace); }
    else expect(false, "unknown op " + op.op);
  }
  return v;
}
const stableJson = (v) => JSON.stringify(v, null, 2) + "\n";
const LOG_TEXTS = { pins: stableJson({ n1: pinsN1, n2: pinsN2 }), entries: stableJson({ n1: E1, n2: E2 }), anchors: stableJson({ n1: AN1, n2: AN2 }) };
for (const m of MUTATIONS) {
  const v = applyOps(m.ops, LOG_TEXTS);
  const res = verifyLog(v.entries, v.anchors, v.pins);
  const exp = m.expected.mayDiffer ? m.expected.node : m.expected;
  if (exp.ok) expect(res.ok === true, `${m.id} ${m.title}: expected ok, got ${JSON.stringify(res.why)}`);
  else expect(res.ok === false && new RegExp(exp.whyRegex).test(res.why[0]), `${m.id} ${m.title}: expected /${exp.whyRegex}/, got ${JSON.stringify(res.why)}`);
}
expect(verifyLog(JSON.parse(LOG_TEXTS.entries).n1, JSON.parse(LOG_TEXTS.anchors).n1, JSON.parse(LOG_TEXTS.pins).n1).ok, "texts round-trip");
const MUTATIONS_FILE = {
  vector: "log-vector-1/mutations", pcmc: "v0.2", spec: ["§2.1", "§2.4", "§2.5", "§2.6", "§1.7 verification order"],
  note: "Each mutation is applied to a deep copy of the n1 value of pins.json / entries.json / anchors.json (or, for op fileText, to the FILE TEXT before parsing), then verifyLog(entries, anchors, pins) must give the expected result. whyRegex is matched against why[0]. mayDiffer items (§1.1) list both conformant outcomes: `node` for a verifier that receives the already-parsed object, `strictText` for a verifier that parses the text strictly.",
  proves: "that each listed rule is exercised by at least one input that violates ONLY that rule (positive controls M01–M06, M55, M71, M73 share the code path)",
  doesNotProve: "that no other violation exists, or anything about rules not listed",
  baseline: { ok: true, head: { seq: 9, headHash: E1[8].hashHex }, epoch: 2, pendingRotation: false, lastAnchorHash: anchorHash(A4.cstr), n2: { ok: true, head: { seq: 2, headHash: E2[1].hashHex }, epoch: 1, pendingRotation: false, lastAnchorHash: anchorHash(AN2[0].cstr) } },
  mutations: MUTATIONS,
};
// =============================================================================
// authz.json — §4 authority over a HOSTILE log. Node n3 is built WITHOUT pins, so its append policy
// (§4.8) is off and every malformed / mis-signed / escalating record is recorded; the authorizer must
// ignore or void each one for exactly the stated reason. Expected warnings are written by hand at each
// record; §4.4 fixes their order (pass 1 ignored, pass 2 void, then REVOKEs, each in log order).
// =============================================================================
const nonceOf = (label) => b64(unhex(sha256(`PCMC/v0.2/vectors/nonce|${label}`)).subarray(0, 16)); // 16 bytes, documented in VECTORS.md
const n3 = makeNode("n3", RUN, { ed: n3ed });
const REC3 = [];
const put = (type, body, title, warning = null) => { const e = n3.append(type, body); REC3.push({ seq: e.seq, type, title, expectedWarning: warning ? warning.replace("@N", `@${e.seq}`) : null }); return e; };
const g3 = (fields, priv) => makeGrant({ run: RUN, nodeId: "n3", ...fields }, priv);
const rawGrant = (fields, priv, mutate = (s) => s) => { const grantJson = mutate(jcs({ v: VERSION, run: RUN, nodeId: "n3", ...fields })); return { grantJson, issuerSig: edSign(priv, TAG.grant + grantJson) }; };
const rv3 = (capId, revoker, priv) => makeRevoke({ run: RUN, nodeId: "n3", capId, revoker }, priv);
put("GRANT", g3({ capId: "cap-root", parentCapId: null, issuer: "trust-root", toAgent: "orchestrator", resource: "*", scopes: ["read", "deploy", "admin"] }, trustRoot.priv), "root grant (wildcard resource)");
put("GRANT", g3({ capId: "cap-team1", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "worker", resource: "mesh/team1", scopes: ["read", "deploy"] }, orchestrator.priv), "delegation, depth 1");
put("GRANT", g3({ capId: "cap-ro", parentCapId: "cap-team1", issuer: "worker", toAgent: "auditor", resource: "mesh/team1/logs", scopes: ["read"] }, worker.priv), "delegation, depth 2");
put("GRANT", g3({ capId: "cap-esc-scope", parentCapId: "cap-team1", issuer: "worker", toAgent: "auditor", resource: "mesh/team1", scopes: ["read", "admin"] }, worker.priv), "scope escalation (admin is not in the parent's scopes)", "GRANT cap-esc-scope @N void: scope escalation");
put("GRANT", g3({ capId: "cap-esc-res", parentCapId: "cap-team1", issuer: "worker", toAgent: "auditor", resource: "mesh/team10", scopes: ["read"] }, worker.priv), "resource escalation (team1 does not cover team10)", "GRANT cap-esc-res @N void: resource escalation");
put("GRANT", g3({ capId: "cap-badsig", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "worker", resource: "mesh/team2", scopes: ["read"] }, mallory.priv), "issuer signature made with another agent's key", "GRANT @N ignored: issuer signature invalid");
put("GRANT", makeGrant({ run: "other-run", nodeId: "n3", capId: "cap-foreign", parentCapId: null, issuer: "trust-root", toAgent: "orchestrator", resource: "*", scopes: ["read"] }, trustRoot.priv), "validly signed for ANOTHER log", "GRANT @N ignored: bound to another log");
put("GRANT", g3({ capId: "cap-dup", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "worker", resource: "mesh/dup", scopes: ["read"] }, orchestrator.priv), "duplicate capId, first occurrence (well-formed on its own)", "GRANT cap-dup @N void: duplicate capId");
put("GRANT", g3({ capId: "cap-dup", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "auditor", resource: "mesh/dup", scopes: ["read"] }, orchestrator.priv), "duplicate capId, second occurrence (ALL occurrences void)", "GRANT cap-dup @N void: duplicate capId");
put("GRANT", g3({ capId: "cap-notholder", parentCapId: "cap-team1", issuer: "mallory", toAgent: "auditor", resource: "mesh/team1/x", scopes: ["read"] }, mallory.priv), "issuer is registered but is not the parent's holder", "GRANT cap-notholder @N void: issuer is not the parent holder");
put("GRANT", g3({ capId: "cap-rootbyagent", parentCapId: null, issuer: "orchestrator", toAgent: "worker", resource: "mesh/zzz", scopes: ["read"] }, orchestrator.priv), "root grant issued by an agent", "GRANT cap-rootbyagent @N void: root grant not issued by trust-root");
put("GRANT", g3({ capId: "cap-nonrootbyroot", parentCapId: "cap-root", issuer: "trust-root", toAgent: "worker", resource: "mesh/q", scopes: ["read"] }, trustRoot.priv), "non-root grant issued by the trust root", "GRANT cap-nonrootbyroot @N void: non-root grant issued by trust-root");
put("GRANT", g3({ capId: "cap-orphan", parentCapId: "cap-missing", issuer: "orchestrator", toAgent: "worker", resource: "mesh/o", scopes: ["read"] }, orchestrator.priv), "parent never granted", "GRANT cap-orphan @N void: parent missing or later in log");
put("GRANT", g3({ capId: "cap-child-of-void", parentCapId: "cap-esc-scope", issuer: "auditor", toAgent: "mallory", resource: "mesh/team1/v", scopes: ["read"] }, auditor.priv), "child of a void grant", "GRANT cap-child-of-void @N void: parent void");
put("GRANT", rawGrant({ capId: "cap-wild", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "worker", resource: "*", scopes: ["read"] }, orchestrator.priv), "wildcard resource on a non-root grant (hand-built: makeGrant throws on it)", "GRANT @N ignored: bad resource");
put("GRANT", { foo: 1 }, "body is not {grantJson, issuerSig}", "GRANT @N ignored: body is not {grantJson, issuerSig}");
put("GRANT", rawGrant({ capId: "cap-loose", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "worker", resource: "mesh/loose", scopes: ["read"] }, orchestrator.priv, (s) => s.replace(/,/g, ", ")), "grantJson with whitespace, validly signed over that text", "GRANT @N ignored: grantJson not canonical / schema");
put("REVOKE", rv3("cap-ro", "worker", worker.priv), "the issuer of cap-ro revokes it (attributed, no warning)");
put("REVOKE", rv3("cap-dup", "mallory", mallory.priv), "revoker outside the chain: revokes anyway, unattributed", "REVOKE cap-dup @N unattributed (revoker is not the trust root, an issuer in the chain, or the holder)");
put("REVOKE", rv3("cap-team2x", "trust-root", trustRoot.priv), "trust root revokes an id that was never granted: burns it (attributed)");
put("REVOKE", rv3("cap-ro", "stranger", stranger.priv), "revoker not in agentPubs: revokes anyway, unattributed", "REVOKE cap-ro @N unattributed (bad or missing revoker signature)");
put("REVOKE", makeRevoke({ run: "other-run", nodeId: "n3", capId: "cap-root", revoker: "trust-root" }, trustRoot.priv), "REVOKE signed for another log: ignored, cap-root stays live", "REVOKE @N ignored: bound to another log");
put("REVOKE", { revokeJson: "{}", revokerSig: "AA==" }, "malformed REVOKE: ignored, revokes nothing", "REVOKE @N ignored: malformed");
put("CLAIM", { capId: "cap-root", grantJson: "not authority", note: "a CLAIM carrying capability-looking members participates in nothing (section 4.9)" }, "CLAIM with capId members");
put("GRANT", g3({ capId: "cap-late-parent", parentCapId: "cap-future", issuer: "worker", toAgent: "auditor", resource: "mesh/future/x", scopes: ["read"] }, worker.priv), "parent appears LATER in the log", "GRANT cap-late-parent @N void: parent missing or later in log");
put("GRANT", g3({ capId: "cap-future", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "worker", resource: "mesh/future", scopes: ["read"] }, orchestrator.priv), "valid grant recorded after its would-be child");
put("CLAIM", { claimId: "end" }, "closing CLAIM");
const AN3a = makeAnchor(n3, { epoch: 1, epochKp: n3ep1, witnesses, k: 2, deterministic: true });
const E3 = clone(n3.entries), AN3 = clone(n3.anchors);
expect(E3.length === 27 && AN3.length === 1 && AN3a.witnessSigs.length === 3, "n3 shape");
const pinsN3 = { ...basePins("n3", n3ed, { "1": n3ep1.pubB64 }), knownHead: { seq: E3.length, headHash: E3[E3.length - 1].hashHex } };
const r3 = verifyLog(E3, AN3, pinsN3);
expect(r3.ok, "n3 verifies: " + JSON.stringify(r3.why));
const expectedWarnings3 = [
  ...REC3.filter((r) => r.type === "GRANT" && r.expectedWarning && r.expectedWarning.includes(" ignored: ")).map((r) => r.expectedWarning),
  ...REC3.filter((r) => r.type === "GRANT" && r.expectedWarning && r.expectedWarning.includes(" void: ")).map((r) => r.expectedWarning),
  ...REC3.filter((r) => r.type === "REVOKE" && r.expectedWarning).map((r) => r.expectedWarning),
];
const az3 = makeAuthorizer(E3, pinsN3);
expect(JSON.stringify(az3.warnings) === JSON.stringify(expectedWarnings3), `n3 warnings:\n got ${JSON.stringify(az3.warnings, null, 1)}\n expected ${JSON.stringify(expectedWarnings3, null, 1)}`);
const expectedGrants3 = ["cap-root", "cap-team1", "cap-ro", "cap-future"];
const expectedVoided3 = { "cap-esc-scope": "scope escalation", "cap-esc-res": "resource escalation", "cap-dup": "duplicate capId", "cap-notholder": "issuer is not the parent holder", "cap-rootbyagent": "root grant not issued by trust-root", "cap-nonrootbyroot": "non-root grant issued by trust-root", "cap-orphan": "parent missing or later in log", "cap-child-of-void": "parent void", "cap-late-parent": "parent missing or later in log" };
const expectedRevoked3 = ["cap-dup", "cap-ro", "cap-team2x"];
expect(JSON.stringify([...az3.grants.keys()]) === JSON.stringify(expectedGrants3), "n3 grants: " + [...az3.grants.keys()].join());
expect(jcs(Object.fromEntries(az3.voided)) === jcs(expectedVoided3), "n3 voided: " + jcs(Object.fromEntries(az3.voided)));
expect(JSON.stringify([...az3.revoked].sort()) === JSON.stringify(expectedRevoked3), "n3 revoked: " + [...az3.revoked].join());
const ALLOW = (chain) => ({ allow: true, why: "ok", chain }), DENY = (why) => ({ allow: false, why });
const asGot = (r) => (r.allow ? { allow: true, why: r.why, chain: r.chain } : { allow: false, why: r.why });
const TUPLES3 = [], TUPLES1 = [];
const tup = (list) => (capId, resource, scope, caller, expected, note) => list.push({ capId, resource, scope, caller, expected, ...(note ? { note } : {}) });
const t3 = tup(TUPLES3), t1 = tup(TUPLES1);
t3("cap-root", "anything/at/all", "read", "orchestrator", ALLOW(["cap-root"]), "the wildcard root covers every resource");
t3("cap-root", "*", "read", "orchestrator", DENY("bad resource"), "the wildcard is never a valid QUERY resource");
t3("cap-root", "a/../b", "read", "orchestrator", DENY("bad resource"));
t3("cap-root", "a", "", "orchestrator", DENY("bad scope/caller"));
t3("cap-root", "a", "read", "trust-root", DENY("bad scope/caller"), "the trust root never acts as a caller");
t3("bad id!", "a", "read", "orchestrator", DENY("bad capId"));
t3("cap-root", "a", "read", "stranger", DENY("caller is not the holder"), "authorize() does not consult agentPubs: plain authorize is for callers already authenticated; presenters use authorizeSigned");
t3("cap-team1", "mesh/team1/svc", "deploy", "worker", ALLOW(["cap-team1", "cap-root"]));
t3("cap-team1", "mesh/team1", "deploy", "worker", ALLOW(["cap-team1", "cap-root"]), "the resource itself is covered");
t3("cap-team1", "mesh/team10", "read", "worker", DENY("out of scope"), "segment boundary");
t3("cap-team1", "mesh/team10/x", "read", "worker", DENY("out of scope"));
t3("cap-team1", "mesh", "read", "worker", DENY("out of scope"), "a parent path is not covered");
t3("cap-team1", "mesh/team1", "admin", "worker", DENY("out of scope"), "scope not in the grant");
t3("cap-team1", "mesh/team1", "read", "auditor", DENY("caller is not the holder"));
t3("cap-ro", "mesh/team1/logs", "read", "auditor", DENY("revoked: cap-ro"), "revoked at seq 18 (and again, unattributed, at seq 21)");
t3("cap-future", "mesh/future", "read", "worker", ALLOW(["cap-future", "cap-root"]), "a grant is live from its own position; the earlier child stays void");
t3("cap-late-parent", "mesh/future/x", "read", "auditor", DENY("void grant: parent missing or later in log"));
t3("cap-esc-scope", "mesh/team1", "read", "auditor", DENY("void grant: scope escalation"), "void even for a scope the parent would allow");
t3("cap-esc-res", "mesh/team10", "read", "auditor", DENY("void grant: resource escalation"));
t3("cap-dup", "mesh/dup", "read", "worker", DENY("void grant: duplicate capId"));
t3("cap-dup", "mesh/dup", "read", "auditor", DENY("void grant: duplicate capId"));
t3("cap-notholder", "mesh/team1/x", "read", "auditor", DENY("void grant: issuer is not the parent holder"));
t3("cap-rootbyagent", "mesh/zzz", "read", "worker", DENY("void grant: root grant not issued by trust-root"));
t3("cap-nonrootbyroot", "mesh/q", "read", "worker", DENY("void grant: non-root grant issued by trust-root"));
t3("cap-orphan", "mesh/o", "read", "worker", DENY("void grant: parent missing or later in log"));
t3("cap-child-of-void", "mesh/team1/v", "read", "mallory", DENY("void grant: parent void"));
t3("cap-badsig", "mesh/team2", "read", "worker", DENY("no such capability"), "IGNORED records are not void: they do not exist");
t3("cap-wild", "mesh/x", "read", "worker", DENY("no such capability"));
t3("cap-loose", "mesh/loose", "read", "worker", DENY("no such capability"));
t3("cap-foreign", "a", "read", "orchestrator", DENY("no such capability"));
t3("cap-team2x", "a", "read", "worker", DENY("no such capability"), "a burnt id that was never granted");
t1("cap-team1-ro", "mesh/team1/logs", "read", "auditor", DENY("revoked: cap-team1"), "a parent REVOKE kills every descendant (R3)");
t1("cap-team1", "mesh/team1", "read", "worker", DENY("revoked: cap-team1"));
t1("cap-team10", "mesh/team10/svc", "read", "worker", ALLOW(["cap-team10", "cap-root"]));
t1("cap-team10", "mesh/team10", "deploy", "worker", DENY("out of scope"));
t1("cap-team10", "mesh/team1", "read", "worker", DENY("out of scope"));
t1("cap-root", "mesh/team10", "deploy", "orchestrator", ALLOW(["cap-root"]));
const checkTuples = (az, tuples, label) => { for (const t of tuples) { const got = asGot(az.authorize(t.capId, t.resource, t.scope, t.caller)); expect(JSON.stringify(got) === JSON.stringify(t.expected), `${label} ${t.capId}/${t.resource}/${t.scope}/${t.caller}: got ${JSON.stringify(got)} expected ${JSON.stringify(t.expected)}`); } };
checkTuples(az3, TUPLES3, "n3");
const az1 = makeAuthorizer(E1, pinsN1);
expect(az1.warnings.length === 0, "log-vector-1 n1 has no authority warnings (append policy was on)");
checkTuples(az1, TUPLES1, "n1");
{ // §4.9 CLAIM invariance, differential
  const azNC = makeAuthorizer(E3.filter((e) => e.type !== "CLAIM"), pinsN3);
  expect(JSON.stringify(azNC.warnings) === JSON.stringify(az3.warnings), "CLAIM invariance: warnings");
  for (const t of TUPLES3) expect(JSON.stringify(asGot(azNC.authorize(t.capId, t.resource, t.scope, t.caller))) === JSON.stringify(t.expected), "CLAIM invariance: " + t.capId);
}
// signed requests (§4.7): one replay cache shared along the sequence, in order
const head3 = { headSeq: E3.length, headHash: E3[E3.length - 1].hashHex };
const SIGNED = [];
const cache3 = new Set();
const az3c = makeAuthorizer(E3, pinsN3, { replayCache: cache3 }), az3nc = makeAuthorizer(E3, pinsN3);
function sreq(name, { requestJson, sigB64 }, expected, note, replayCache = "shared") {
  const az = replayCache === "shared" ? az3c : replayCache === "none" ? az3nc : makeAuthorizer(E3, pinsN3, { replayCache: new Set() });
  const got = asGot(az.authorizeSigned(requestJson, sigB64));
  expect(JSON.stringify(got) === JSON.stringify(expected), `${name}: got ${JSON.stringify(got)} expected ${JSON.stringify(expected)}`);
  SIGNED.push({ name, requestJson, sigB64, replayCache, expected, ...(note ? { note } : {}) });
}
const mkReq = (fields, priv, label) => makeAuthzRequest({ run: RUN, nodeId: "n3", ...head3, ...fields }, priv, nonceOf(label));
const baseReq = (label, extra = {}) => ({ v: VERSION, run: RUN, nodeId: "n3", capId: "cap-team1", resource: "mesh/team1/svc", scope: "deploy", caller: "worker", nonce: nonceOf(label), ...head3, ...extra });
const rawReq = (obj, priv, mutate = (s) => s) => { const requestJson = mutate(jcs(obj)); return { requestJson, sigB64: edSign(priv, TAG.authz + requestJson) }; };
const W1 = { capId: "cap-team1", resource: "mesh/team1/svc", scope: "deploy", caller: "worker" };
const R01 = mkReq(W1, worker.priv, "R01"), R11 = mkReq({ capId: "cap-ro", resource: "mesh/team1/logs", scope: "read", caller: "auditor" }, auditor.priv, "R11");
sreq("R01-valid", R01, ALLOW(["cap-team1", "cap-root"]), "worker presents cap-team1 at the current head");
sreq("R02-replay", R01, DENY("replayed request"), "the same (caller, nonce) again");
sreq("R03-older-head", makeAuthzRequest({ run: RUN, nodeId: "n3", ...W1, headSeq: 20, headHash: E3[19].hashHex }, worker.priv, nonceOf("R03")), ALLOW(["cap-team1", "cap-root"]), "an OLDER head that is a prefix of this log is fine: authority only shrinks, so evaluating at a newer head is safe");
sreq("R04-wrong-head-hash", makeAuthzRequest({ run: RUN, nodeId: "n3", ...W1, headSeq: E3.length, headHash: E3[E3.length - 2].hashHex }, worker.priv, nonceOf("R04")), DENY("request head is not a prefix of this log"));
sreq("R05-head-beyond-log", makeAuthzRequest({ run: RUN, nodeId: "n3", ...W1, headSeq: E3.length + 1, headHash: head3.headHash }, worker.priv, nonceOf("R05")), DENY("request head is not a prefix of this log"), "the presenter saw a longer log than this verifier: the verifier is rolled back or stale and denies");
sreq("R06-unknown-caller", mkReq({ ...W1, caller: "stranger" }, stranger.priv, "R06"), DENY("unknown caller"));
sreq("R07-wrong-key", mkReq(W1, mallory.priv, "R07"), DENY("request signature invalid"), "caller worker, signed with mallory's key");
sreq("R08-short-nonce", rawReq(baseReq("R08", { nonce: b64(unhex(sha256("PCMC/v0.2/vectors/nonce|R08")).subarray(0, 8)) }), worker.priv), DENY("bad nonce"), "8-byte nonce (hand-built: makeAuthzRequest refuses it)");
sreq("R09-other-log", makeAuthzRequest({ run: "other-run", nodeId: "n3", ...W1, ...head3 }, worker.priv, nonceOf("R09")), DENY("request bound to another log"));
sreq("R10-non-canonical", rawReq(baseReq("R10"), worker.priv, (s) => s.replace(/,/g, ", ")), DENY("bad request"), "requestJson with whitespace, validly signed over that text");
sreq("R11-revoked-cap", R11, DENY("revoked: cap-ro"), "a well-formed request for a revoked capability: denied, and its nonce is SPENT");
sreq("R12-replay-of-denied", R11, DENY("replayed request"), "the nonce was consumed before authorize() ran");
sreq("R13-fresh-nonce", mkReq(W1, worker.priv, "R13"), ALLOW(["cap-team1", "cap-root"]), "same content as R01 with a fresh nonce");
sreq("R14-bad-version", rawReq(baseReq("R14", { v: 1 }), worker.priv), DENY("bad request"));
sreq("R15-trust-root-caller", rawReq(baseReq("R15", { caller: "trust-root" }), trustRoot.priv), DENY("unknown caller"), "the reserved name is never in agentPubs");
sreq("R16-nonce-pad-bits", rawReq(baseReq("R16", { nonce: "AAAAAAAAAAAAAAAAAAAAAB==" }), worker.priv), DENY("bad nonce"), "16 bytes under a lenient decoder, but not strict base64");
sreq("R17-head-seq-zero", rawReq(baseReq("R17", { headSeq: 0 }), worker.priv), DENY("request head is not a prefix of this log"));
sreq("R18-extra-member", rawReq({ ...baseReq("R18"), extra: 1 }, worker.priv), DENY("bad request"), "closed schema");
sreq("R19-no-replay-cache", R01, DENY("no replay cache configured"), "an authorizer built without a replay cache denies every signed request", "none");
sreq("R20-fresh-cache-accepts-replay", R01, ALLOW(["cap-team1", "cap-root"]), "the replay cache is VERIFIER state (section 7.2): a verifier that lost it accepts one replay per lost nonce", "fresh");
const AUTHZ = {
  vector: "authz", pcmc: "v0.2", spec: ["§4.1–§4.9", "§1.3 reserved name", "§4.3 resources"],
  proves: "that the authorizer ignores, voids, revokes and attributes exactly as §4.4–§4.7 state on these records, that CLAIMs change nothing (§4.9), and the replay/binding rules of §4.7 on this request sequence",
  doesNotProve: "that the policy is complete or that other record shapes are handled; no expiry/caveats exist (§4.10); delegation depth 32 is not exercised here",
  n3: {
    note: "A hostile-friendly log: node n3 was built WITHOUT pins so its append policy (§4.8) is off. verifyLog(entries, anchors, pins) is ok; the authorizer then runs over the entries. `records` lists, per entry, what it is and the warning the authorizer must emit (null = none). Warnings come in §4.4 order: pass-1 ignored (log order), pass-2 void (log order), REVOKE warnings (log order).",
    pins: pinsN3, entries: E3, anchors: AN3, verifyLog: { ok: true, head: r3.head, epoch: 1 },
    records: REC3, expectedWarnings: expectedWarnings3, expectedGrants: expectedGrants3, expectedVoided: expectedVoided3, expectedRevokedSorted: expectedRevoked3,
    tuples: TUPLES3,
    claimInvariance: "authorize() over `entries` with every CLAIM removed MUST give identical results AND warnings for every tuple (§4.9)",
    signedRequests: { note: "Evaluate in order. replayCache 'shared' = one Set shared by the whole sequence; 'none' = an authorizer built without a replay cache; 'fresh' = a new authorizer with an EMPTY Set. Nonces are base64 of the first 16 bytes of sha256('PCMC/v0.2/vectors/nonce|<name>').", head: head3, sequence: SIGNED },
  },
  logVector1: { note: "tuples over log-vector-1/{pins,entries}.json n1 (REVOKE of cap-team1 at seq 7 kills cap-team1-ro)", expectedWarnings: [], tuples: TUPLES1 },
};

// =============================================================================
// grant-sig.json — §4.2 / §4.5 / §4.7 hop signatures: canonical JSON -> tagged preimage -> Ed25519
// =============================================================================
const grantFromEntry = (e) => { const body = parseCanonical(e.bodyJson, SCHEMA.grantBody); const g = parseCanonical(body.grantJson, SCHEMA.grant); return { body, g }; };
const grantSigItem = (name, e, signer, note) => {
  const { body, g } = grantFromEntry(e);
  const issuerPub = g.issuer === "trust-root" ? trustRoot.pubB64 : agentPubs[g.issuer];
  expect(signer.pubB64 === issuerPub && edVerify(issuerPub, TAG.grant + body.grantJson, body.issuerSig), name + " issuer signature");
  return { name, source: `${e.run}/${e.node} seq ${e.seq}`, fields: g, grantJson: body.grantJson, preimage: TAG.grant + body.grantJson, issuer: g.issuer, issuerSeedLabel: `ed25519/${signer.name}`, issuerSeedHex: seedHexOf(`ed25519/${signer.name}`), issuerPubB64: issuerPub, issuerSig: body.issuerSig, bodyJson: e.bodyJson, ...(note ? { note } : {}) };
};
const revokeSigItem = (name, e, signer, attributed, note) => {
  const body = parseCanonical(e.bodyJson, SCHEMA.revokeBody); const rv = parseCanonical(body.revokeJson, SCHEMA.revoke);
  const pub = rv.revoker === "trust-root" ? trustRoot.pubB64 : (agentPubs[rv.revoker] ?? null);
  return { name, source: `${e.run}/${e.node} seq ${e.seq}`, fields: rv, revokeJson: body.revokeJson, preimage: TAG.revoke + body.revokeJson, revoker: rv.revoker, revokerSeedLabel: `ed25519/${signer.name}`, revokerSeedHex: seedHexOf(`ed25519/${signer.name}`), revokerPubB64: signer.pubB64, revokerKeyRegistered: pub !== null, revokerSig: body.revokerSig, signatureVerifies: pub !== null && edVerify(pub, TAG.revoke + body.revokeJson, body.revokerSig), attributed, bodyJson: e.bodyJson, ...(note ? { note } : {}) };
};
const wrongKeySig = edSign(mallory.priv, TAG.grant + grantFromEntry(E1[2]).body.grantJson);
const wrongTagSig = edSign(orchestrator.priv, TAG.revoke + grantFromEntry(E1[2]).body.grantJson);
expect(!edVerify(orchestrator.pubB64, TAG.grant + grantFromEntry(E1[2]).body.grantJson, wrongKeySig) && !edVerify(orchestrator.pubB64, TAG.grant + grantFromEntry(E1[2]).body.grantJson, wrongTagSig), "negative grant signatures");
const GRANT_SIG = {
  vector: "grant-sig", pcmc: "v0.2", spec: ["§1.4 tags", "§4.2 GRANT", "§4.5 REVOKE", "§4.7 authz request"],
  rules: { grant: "issuerSig = Ed25519( issuerKey, utf8('PCMC/v2/grant|' + grantJson) ); grantJson = JCS of { v, run, nodeId, capId, parentCapId, issuer, toAgent, resource, scopes }", revoke: "revokerSig = Ed25519( revokerKey, utf8('PCMC/v2/revoke|' + revokeJson) ); revokeJson = JCS of { v, run, nodeId, capId, revoker }", authzRequest: "sigB64 = Ed25519( agentPubs[caller], utf8('PCMC/v2/authz-request|' + requestJson) )", key: "issuer 'trust-root' -> pins.trustRootPub, otherwise pins.agentPubs[issuer] (absent -> invalid)" },
  proves: "the exact preimage bytes and deterministic Ed25519 signatures of hop records (Ed25519 signing is deterministic, so a clean-room signer with the seed must reproduce each signature byte for byte)",
  doesNotProve: "chain validity of the records (authz.json does)",
  note: "Every field of a grant, revoke or request is an id, a path, hex, base64 or a small integer by grammar, so these preimages are pure ASCII by construction; non-ASCII payload bytes are exercised in entry-hash.json (CLAIM bodies).",
  grants: [grantSigItem("cap-root", E1[1], trustRoot, "root grant signed by the trust root"), grantSigItem("cap-team1", E1[2], orchestrator), grantSigItem("cap-team1-ro", E1[4], worker), grantSigItem("cap-team10", E1[7], orchestrator), grantSigItem("n3-cap-root", E3[0], trustRoot, "scopes array of three ids")],
  revokes: [revokeSigItem("n1-cap-team1", E1[6], orchestrator, true, "issuer of cap-team1 revokes it"), revokeSigItem("n3-cap-ro-by-issuer", E3[17], worker, true), revokeSigItem("n3-cap-dup-by-mallory", E3[18], mallory, false, "valid signature, but mallory is not the trust root, an issuer in the chain or the holder"), revokeSigItem("n3-cap-ro-by-stranger", E3[20], stranger, false, "the revoker is not registered in agentPubs: no key to verify under")],
  authzRequests: SIGNED.filter((s) => ["R01-valid", "R03-older-head", "R11-revoked-cap"].includes(s.name)).map((s) => ({ name: s.name, requestJson: s.requestJson, preimage: TAG.authz + s.requestJson, caller: JSON.parse(s.requestJson).caller, callerSeedLabel: `ed25519/${JSON.parse(s.requestJson).caller}`, callerSeedHex: seedHexOf(`ed25519/${JSON.parse(s.requestJson).caller}`), callerPubB64: agentPubs[JSON.parse(s.requestJson).caller], sigB64: s.sigB64 })),
  negatives: [
    { name: "grant-signed-by-another-key", grantJson: grantFromEntry(E1[2]).body.grantJson, preimage: TAG.grant + grantFromEntry(E1[2]).body.grantJson, verifyUnder: "orchestrator", verifyUnderPubB64: orchestrator.pubB64, issuerSig: wrongKeySig, verifies: false, note: "signed by mallory" },
    { name: "grant-signed-under-the-revoke-tag", grantJson: grantFromEntry(E1[2]).body.grantJson, preimage: TAG.grant + grantFromEntry(E1[2]).body.grantJson, verifyUnder: "orchestrator", verifyUnderPubB64: orchestrator.pubB64, issuerSig: wrongTagSig, verifies: false, note: "the right key over the right JSON but the wrong domain tag ('PCMC/v2/revoke|'): domain separation" },
    { name: "grant-valid-control", grantJson: grantFromEntry(E1[2]).body.grantJson, preimage: TAG.grant + grantFromEntry(E1[2]).body.grantJson, verifyUnder: "orchestrator", verifyUnderPubB64: orchestrator.pubB64, issuerSig: grantFromEntry(E1[2]).body.issuerSig, verifies: true },
  ],
};

// =============================================================================
// detector.json — §3.4 equivocation detection. Every artefact below is signed with the REAL node,
// epoch and witness keys (the adversary model of §3.3: a coordinator that signs two histories).
// Expected fork sets are hand-derived from the §3.4 rules and asserted order-insensitively.
// =============================================================================
const ART = { A1: AN1[0], A2: AN1[1], A3: AN1[2], A4: AN1[3], N2A1: AN2[0], A4alt, Balt, P1, P2, A4altBadNodeSig };
const tamperedN1 = clone(E1); tamperedN1[2].hashHex = tamperedN1[2].hashHex.slice(0, 63) + (tamperedN1[2].hashHex.endsWith("0") ? "1" : "0");
const LOGS = { honestN1: E1, altE6, altE9, tamperedN1 };
const DPINS = { det1: clone(pinsN1base), det2: { ...clone(pinsN1base), epochPubs: { "1": ep1.pubB64, "2": ep2.pubB64 } }, n2: clone(pinsN2), badK: { ...clone(pinsN1base), k: 1 } };
const seqOfA = (a) => JSON.parse(a.cstr).seq, headOfA = (a) => JSON.parse(a.cstr).headHash;
const F = (kind, aName, bName, reason, witnessId) => { const a = ART[aName], b = ART[bName]; const f = { kind, run: RUN, nodeId: "n1", seqs: [seqOfA(a), seqOfA(b)], heads: [headOfA(a), headOfA(b)], anchorHashes: [anchorHash(a.cstr), anchorHash(b.cstr)], reason }; if (witnessId) f.witnessId = witnessId; if (seqOfA(a) === seqOfA(b)) f.seq = seqOfA(a); return f; };
const FW = (aName, bName, reason, wids) => [F("coordinator", aName, bName, reason), ...wids.map((w) => F("witness", aName, bName, reason, w))];
const R_SAME = "same seq, different heads", R_CONTENT = "same seq and head, different anchor content (chain / epoch / rotation commitment)";
const R_HIST = (b, a) => `history behind head @${b} does not contain the attested head @${a}`, R_CHAIN = (b, a) => `anchor chain behind seq ${b} does not include the attested anchor @${a}`;
const JUNK = ["junk", 5, null, {}, { cstr: "x", nodeEdSig: "", nodeMldsaSig: "", witnessSigs: [] }, (({ witnessSigs, ...r }) => r)(clone(A4)), { ...clone(A4), nodeEdSig: A2.nodeEdSig }];
const DET_CASES = [];
const det = (name, pins, anchors, logs, forks, note, extra = {}) => DET_CASES.push({ name, pins, anchors, logs, expected: { fork: forks.length > 0, forks }, note, ...extra });
det("D01-same-seq-fork-epoch2-key-via-commitment", "det1", ["A2", "A4", "A4alt"], [], FW("A4", "A4alt", R_SAME, ["w1", "w2"]), "A4 and A4alt (seq 9, different heads) are both signed under the epoch-2 key, which is NOT pinned: it is trusted because A2 (pinned epoch-1 key) carries the node-signed rotation commitment to it. The coordinator and the two witnesses that signed both are accused; w3 signed only A4.");
det("D01b-epoch2-key-unreachable-no-verdict", "det1", ["A4", "A4alt"], [], [], "without A2 the epoch-2 key cannot be authenticated: neither anchor participates and nobody is accused (P8: no accusation under an unverifiable key)");
det("D01c-same-seq-fork-epoch2-key-pinned", "det2", ["A4", "A4alt"], [], FW("A4", "A4alt", R_SAME, ["w1", "w2"]), "the same pair with the epoch-2 key pinned");
det("D02-two-honest-nodes", "det1", ["A1", "A2", "A3", "A4", "N2A1"], [], [], "n2's anchor is not a participant under n1's pins (R7)");
det("D02b-two-honest-nodes-under-n2-pins", "n2", ["A1", "A2", "A3", "A4", "N2A1"], [], [], "under n2's pins only N2A1 participates");
det("D03-missing-link-no-verdict", "det2", ["Balt", "A4"], [], [], "Balt (seq 6, alternative history) and A4 (seq 9): A4's prevAnchorHash points at A3, which is not supplied, and no log is supplied, so the detector gives NO verdict (D6/D17: it never guesses)");
det("D03b-complete-chain-convicts", "det1", ["Balt", "A1", "A2", "A3"], [], [...FW("Balt", "A2", R_SAME, ["w1", "w2"]), ...FW("Balt", "A3", R_CHAIN(8, 6), ["w1", "w2", "w3"])], "with the honest chain supplied: Balt vs A2 is a same-seq fork (w3 did not sign A2), and A3's chain reaches genesis without Balt (all three witnesses signed Balt and A3). Balt vs A1 is consistent (Balt chains from A1).");
det("D04-log-based-conviction", "det2", ["Balt", "A4"], ["honestN1"], FW("Balt", "A4", R_HIST(9, 6), ["w1", "w2", "w3"]), "the honest log ends at A4's head and does not contain Balt's head at seq 6: the history test convicts even though the anchor chain has a gap");
det("D04b-irrelevant-log-no-verdict", "det2", ["Balt", "A4"], ["altE6"], [], "the supplied log ends at Balt's head, not A4's: it says nothing about the pair; the chain test still has its gap");
det("D05-junk-log-ignored", "det2", ["Balt", "A4"], ["tamperedN1"], [], "a log whose entry 3 hash is wrong does not verify and is ignored (positive control: D04)");
det("D06-both-tests-always-applied", "det1", ["A2", "P1", "P2"], ["honestN1"], FW("A2", "P2", R_CHAIN(8, 6), ["w1", "w2"]), "P1/P2 are a SECOND genesis-rooted anchor chain over the SAME entries (P1 rotates at seq 4 instead of 6). The honest log contains both heads, so the history test is silent, but P2's anchor chain reaches genesis without A2: still a fork (red-team L4-1). w3 did not sign A2.");
det("D06b-chain-test-alone", "det1", ["A2", "P1", "P2"], [], FW("A2", "P2", R_CHAIN(8, 6), ["w1", "w2"]), "the same verdict without any log");
det("D06c-same-seq-same-head-different-content", "det1", ["A1", "P1"], [], FW("A1", "P1", R_CONTENT, ["w1", "w2", "w3"]), "A1 and P1 attest the same head at seq 4 but P1 carries a rotation commitment: two different committing objects for one seq (§3.3)");
det("D07-unsigned-artefact-ignored", "det2", ["A4", "A4altBadNodeSig"], [], [], "A4altBadNodeSig carries A4's ML-DSA signature over A4alt's cstr: the node signature fails, so the artefact does not participate and nobody is accused (positive control: D01c)");
det("D08-honest-chain", "det1", ["A1", "A2", "A3", "A4"], [], [], "an honest chain with a rotation and several anchors per epoch never forks");
det("D08b-honest-chain-with-log", "det1", ["A1", "A2", "A3", "A4"], ["honestN1"], [], "");
det("D09-partial-honest-set", "det2", ["A1", "A3"], [], [], "a gap in the supplied chain (A2 missing) gives no verdict, not a fork");
det("D10-fork-log-only", "det1", ["A1", "A2", "A3", "A4"], ["altE9"], [], "the alternative log alone (no alternative anchor) proves nothing: the detector judges signed anchors");
det("D11-junk-anchors-ignored", "det1", ["A2", "A4", "A4alt"], [], FW("A4", "A4alt", R_SAME, ["w1", "w2"]), "non-objects, wrong schemas, unparsable cstr, a copy of A4 without witnessSigs (schema) and a copy of A4 with A2's Ed25519 signature (not node-signed) are all skipped: same verdict as D01", { extraAnchors: JUNK });
det("D11b-duplicate-anchor-object", "det1", ["A2", "A4", "A4alt"], [], FW("A4", "A4alt", R_SAME, ["w1", "w2"]), "a second copy of A4 whose witnessSigs is not an array is schema-valid and node-signed, so it participates; it is the SAME anchor (same anchorHash), so the set of inconsistent pairs is unchanged. The reference reports the coordinator pair a second time with [a,b] swapped (its de-duplication key is ordered); checkers compare SETS of unordered pairs, so this is not a conformance difference — see VECTORS.md.", { extraAnchors: [{ ...clone(A4), witnessSigs: "not-an-array" }] });
det("D12-bad-pins", "badK", ["A2", "A4", "A4alt"], [], [], "invalid pins: no verdict, `why` set", { expectedWhy: "pins: quorum intersection violated (2k=2 <= n=3)" });
// forks are compared as a SET of unordered pairs: §3.4 defines which pairs are inconsistent and who is accused, not an order
const forkKey = (f) => jcs({ kind: f.kind, witnessId: f.witnessId ?? null, reason: f.reason, seq: f.seq ?? null, pair: [0, 1].map((i) => ({ anchorHash: f.anchorHashes[i], seq: f.seqs[i], head: f.heads[i] })).sort((x, y) => (x.anchorHash < y.anchorHash ? -1 : 1)) });
const forkSet = (fs) => [...new Set(fs.map(forkKey))].sort();
for (const c of DET_CASES) {
  const anchorsIn = [...c.anchors.map((n) => clone(ART[n])), ...clone(c.extraAnchors ?? [])];
  const res = detectEquivocation(anchorsIn, clone(DPINS[c.pins]), c.logs.map((n) => clone(LOGS[n])));
  expect(res.fork === c.expected.fork, `${c.name}: fork flag ${res.fork}`);
  expect(JSON.stringify(forkSet(res.forks)) === JSON.stringify(forkSet(c.expected.forks)), `${c.name}: forks\n got ${JSON.stringify(res.forks, null, 1)}\n expected ${JSON.stringify(c.expected.forks, null, 1)}`);
  if (c.name === "D11b-duplicate-anchor-object" && res.forks.length !== c.expected.forks.length) divergences.push({ where: "detector.json D11b (reporting only)", spec: "§3.4: one report per inconsistent pair of anchors (an anchor's identity is anchorHash(cstr))", code: `detectEquivocation reports the coordinator pair twice (${res.forks.length} forks for ${c.expected.forks.length} distinct accusations) when the input holds two objects for one anchor: the de-duplication key is "aHash|bHash" ordered by input position for equal seqs. Harmless (both reports are true), fixed by skipping a parsed anchor whose anchorHash was already seen.` });
  if (c.expectedWhy) expect(res.why === c.expectedWhy, `${c.name}: why ${res.why}`);
}
const DETECTOR = {
  vector: "detector", pcmc: "v0.2", spec: ["§3.3", "§3.4", "§7.1 P6/P8"],
  proves: "that detectEquivocation returns exactly these accusation sets on these artefacts: positives for the three inconsistency reasons, negatives for honest chains, two honest nodes, missing links, junk logs and unsigned artefacts",
  doesNotProve: "that forks are prevented (they are not: these artefacts verify under a stateless verifier, see mutations M73) or that every fork shape is detected; a missing link or log is a NO verdict by design",
  comparison: "forks are compared as a SET of unordered pairs keyed by (kind, witnessId, reason, seq, {anchorHash, seq, head} x 2): the reference emits [a, b] ordered by seq then by input position, and may report a pair twice when the input holds two objects for one anchor (D11b); neither is normative",
  note: "`anchors` and `logs` name entries of `artefacts` / `logs`; `extraAnchors` are inline values appended after them; `pins` names an entry of `pins`. All artefacts are signed with the REAL keys of log-vector-1 (A4alt/Balt/P1/P2 by the adversary of §3.3 who holds them). A4altBadNodeSig = A4alt with A4's nodeMldsaSig.",
  pins: DPINS, artefacts: ART, logs: LOGS, cases: DET_CASES,
};
// =============================================================================
// seal.json — §5 hybrid seal. Deterministic through the test hooks (PCMC_TEST_HOOKS=1): fixed IV,
// fixed ML-KEM encapsulation randomness m, fixed X25519 ephemeral. Every intermediate is published
// so a verifier without a FIPS 203 library can still check the HKDF and AES-GCM stages from ssM.
// =============================================================================
const X_PKCS8 = Buffer.from("302e020100300506032b656e04220420", "hex"), X_SPKI = Buffer.from("302a300506032b656e032100", "hex");
const xPrivKeyOf = (raw) => createPrivateKey({ key: Buffer.concat([X_PKCS8, Buffer.from(raw)]), format: "der", type: "pkcs8" });
const xPubRawOf = (privKey) => { const der = createPublicKey(privKey).export({ type: "spki", format: "der" }); return new Uint8Array(der.subarray(der.length - 32)); };
const xDH = (privRaw, peerRaw) => new Uint8Array(diffieHellman({ privateKey: xPrivKeyOf(privRaw), publicKey: createPublicKey({ key: Buffer.concat([X_SPKI, Buffer.from(peerRaw)]), format: "der", type: "spki" }) }));
expect(hex(xPubRawOf(xPrivKeyOf(RECIP_X_PRIV))) === hex(recipXPub), "recipient X25519 public key from its private scalar");
const stripSig = ({ senderSig, ...rest }) => rest;
function sealVector(name, { plaintext, aad, sender = null, note }) {
  const iv = seedBytes(`seal/${name}/iv`, 12), kemSeed = seedBytes(`seal/${name}/ml-kem-m`), xPriv = seedBytes(`seal/${name}/x25519-ephemeral`);
  const opts = { sender: sender ? { id: sender.name, priv: sender.priv } : null, test: { iv, kemSeed, xPriv } };
  const env = seal(recipient.pubB64, plaintext, aad, opts);
  expect(JSON.stringify(seal(recipient.pubB64, plaintext, aad, opts)) === JSON.stringify(env), name + ": seal is deterministic under the hooks");
  const { cipherText: ctM, sharedSecret: ssM } = ml_kem768.encapsulate(recipMlkemPub, kemSeed);
  expect(b64(ctM) === env.ct, name + ": ct equals the seeded encapsulation");
  const epk = xPubRawOf(xPrivKeyOf(xPriv)); expect(b64(epk) === env.epk, name + ": epk");
  const ssX = xDH(xPriv, recipXPub);
  const senderId = sender ? sender.name : "";
  const context = sealContext(aad, senderId);
  const key = deriveSealKey({ ssM, ssX, ctM, epk, xPub: recipXPub, mlkemPub: recipMlkemPub, context });
  const ptBytes = typeof plaintext === "string" ? Buffer.from(plaintext, "utf8") : Buffer.from(plaintext);
  { const d = createDecipheriv("aes-256-gcm", key, Buffer.from(iv), { authTagLength: 16 }); d.setAAD(context); d.setAuthTag(Buffer.from(ub64Strict(env.tag))); const pt = Buffer.concat([d.update(env.data === "" ? Buffer.alloc(0) : Buffer.from(ub64Strict(env.data))), d.final()]); expect(pt.equals(ptBytes), name + ": AES-GCM under the published key"); }
  const opened = open(recipient.secret, env, aad, sender ? { expectedSender: { id: sender.name, pubB64: sender.pubB64 } } : {});
  expect(Buffer.from(opened).equals(ptBytes), name + ": open round-trip");
  expect(ub64Strict(env.tag).length === 16 && ub64Strict(env.iv).length === 12 && ub64Strict(env.ct).length === 1088 && ub64Strict(env.epk).length === 32, name + ": lengths");
  if (sender) expect(edVerify(sender.pubB64, SENDER_TAG + jcs(stripSig(env)), env.senderSig), name + ": sender signature");
  const aadB = aadBytes(aad);
  return {
    name, plaintextHex: hex(ptBytes), ...(typeof plaintext === "string" ? { plaintextUtf8: plaintext } : {}), aadHex: hex(aadB), ...(typeof aad === "string" ? { aadUtf8: aad } : {}),
    senderId, ...(sender ? { senderSeedLabel: `ed25519/${sender.name}`, senderSeedHex: seedHexOf(`ed25519/${sender.name}`), senderPubB64: sender.pubB64 } : {}),
    recipient: "keys.json sealRecipient", kemSeedHex: hex(kemSeed), ephemeralXPrivHex: hex(xPriv), epkHex: hex(epk), ivHex: hex(iv),
    contextHex: hex(context), ssMHex: hex(ssM), ssXHex: hex(ssX), ikmHex: hex(Buffer.concat([ssM, ssX, ctM, epk, recipXPub, recipMlkemPub].map((x) => Buffer.from(x)))), saltHex: hex(SEAL_SALT), keyHex: hex(key),
    envelope: env, ...(sender ? { senderSigMessage: SENDER_TAG + jcs(stripSig(env)) } : {}), ...(note ? { note } : {}),
  };
}
const S2_AAD = new Uint8Array(Buffer.concat([Buffer.from("PCMC/interop", "utf8"), Buffer.from([0x00, 0xff, 0x80, 0x0a])]));
const S1 = sealVector("S1", { plaintext: "hello mesh", aad: "ctx-1", note: "unsigned; text plaintext and text aad (UTF-8)" });
const S2 = sealVector("S2", { plaintext: new Uint8Array([0x00, 0xff, 0x80, 0x0a]), aad: S2_AAD, sender: orchestrator, note: "sender-signed by orchestrator; binary plaintext and binary aad (aad is bytes on the wire and is never stored)" });
const S3 = sealVector("S3", { plaintext: "", aad: "", note: "empty plaintext and empty aad: data is the empty string; the tag still authenticates the context" });
const S4 = sealVector("S4", { plaintext: `h${EACUTE}llo ${GRIN}`, aad: "ctx-2", sender: worker, note: "non-ASCII plaintext (UTF-8 encoded), sender-signed by worker" });
const S5 = sealVector("S5", { plaintext: new Uint8Array(Array.from({ length: 100 }, (_, i) => i)), aad: "big", note: "100-byte plaintext (bytes 0x00..0x63)" });
const DO1 = sealVector("DO1", { plaintext: "decrypt me", aad: "do-1" }), DO2 = sealVector("DO2", { plaintext: "signed decrypt", aad: "do-2", sender: mallory });
const decryptOnly = (v, expectedSender) => ({ name: v.name, envelope: v.envelope, aadHex: v.aadHex, ...(v.aadUtf8 !== undefined ? { aadUtf8: v.aadUtf8 } : {}), expectedSender: expectedSender ? { id: expectedSender.name, pubB64: expectedSender.pubB64 } : null, recipient: "keys.json sealRecipient (rebuild the secret from mlkemSeedHex and xPrivHex)", expectedPlaintextHex: v.plaintextHex, ssMHexForVerifiersWithoutMlKem: v.ssMHex, note: "open() must return exactly expectedPlaintextHex. ssMHex is published ONLY so a verifier without ML-KEM can still check the HKDF/AES-GCM stages; a real recipient obtains it by decapsulation." });
const recipient2 = kemKeypair({ mlkemSeed: seedBytes("ml-kem-768/seal-recipient-2", 64), xPriv: seedBytes("x25519/seal-recipient-2") });
const NEG = [];
function neg(name, env, aad, expectedSender, errorRegex, exercises, note, secret = recipient.secret) {
  let threw = null, got;
  try { got = open(secret, env, aad, expectedSender ? { expectedSender } : {}); } catch (e) { threw = e.message; }
  expect(threw !== null, `${name}: open must throw (returned ${got && hex(got)})`);
  expect(new RegExp(errorRegex).test(threw), `${name}: expected /${errorRegex}/ got ${JSON.stringify(threw)}`);
  const aadField = (typeof aad === "string" || aad instanceof Uint8Array) ? { aadHex: hex(aadBytes(aad)) } : { aadInvalidValue: aad };
  NEG.push({ name, envelope: env, ...aadField, expectedSender: expectedSender ?? null, ...(secret !== recipient.secret ? { recipient: "recipient-2 (seeds ml-kem-768/seal-recipient-2 and x25519/seal-recipient-2 in VECTORS.md)" } : {}), expectThrows: true, errorRegex, observedReferenceError: threw, exercises, ...(note ? { note } : {}) });
}
const trunc = (s, n) => b64(ub64Strict(s).subarray(0, n));
const flipLastByte = (s) => { const u = Buffer.from(ub64Strict(s)); u[u.length - 1] ^= 1; return b64(u); };
const AEAD = "Unsupported state or unable to authenticate data";
const E1v = S1.envelope, E2v = S2.envelope, SND = { id: "orchestrator", pubB64: orchestrator.pubB64 }, MAL = { id: "mallory", pubB64: mallory.pubB64 };
neg("tag-15-bytes", { ...E1v, tag: trunc(E1v.tag, 15) }, "ctx-1", null, rx("malformed envelope"), "§5.2 tag length (the vector §6.6 names)");
neg("tag-4-bytes", { ...E1v, tag: trunc(E1v.tag, 4) }, "ctx-1", null, rx("malformed envelope"), "§5.2 tag length");
neg("ct-1087-bytes", { ...E1v, ct: trunc(E1v.ct, 1087) }, "ctx-1", null, rx("malformed envelope"), "§5.2 / §1.6 ct length");
neg("epk-31-bytes", { ...E1v, epk: trunc(E1v.epk, 31) }, "ctx-1", null, rx("malformed envelope"), "§5.2 / §1.6 epk length");
neg("iv-11-bytes", { ...E1v, iv: trunc(E1v.iv, 11) }, "ctx-1", null, rx("malformed envelope"), "§5.2 / §1.6 iv length");
neg("data-not-strict-base64", { ...E1v, data: "AB==" }, "ctx-1", null, rx("malformed envelope"), "§1.2 applied to data (non-zero pad bits)");
if (/[+/]/.test(S5.envelope.data)) neg("data-base64url", { ...S5.envelope, data: urlsafe(S5.envelope.data) }, "big", null, rx("malformed envelope"), "§1.2 applied to data (base64url alphabet)");
neg("extra-member", { ...E1v, aad: "ctx-1" }, "ctx-1", null, rx("malformed envelope"), "§1.5 closed schema (aad is never stored)");
neg("missing-iv", (({ iv, ...r }) => r)(E1v), "ctx-1", null, rx("malformed envelope"), "§1.5 closed schema");
neg("senderId-without-senderSig", stripSig(E2v), S2_AAD, SND, rx("malformed envelope"), "§1.5: the two sender members come together");
neg("header-kem", { ...E1v, kem: "ml-kem-1024+x25519" }, "ctx-1", null, rx("unsupported header field kem"), "§5.2 header (fixed literal, never recomputed)");
neg("header-v", { ...E1v, v: 1 }, "ctx-1", null, rx("unsupported header field v"), "§5.2 header");
neg("header-aead", { ...E1v, aead: "aes-128-gcm" }, "ctx-1", null, rx("unsupported header field aead"), "§5.2 header");
neg("wrong-aad", E1v, "ctx-2", null, rx(AEAD), "§5.1 the aad is in the key AND in the AAD");
neg("aad-not-string-or-bytes", E1v, 5, null, "aad", "§5.1 step 1: aad must be a string or bytes (TypeError)");
neg("wrong-recipient", E1v, "ctx-1", null, rx(AEAD), "§5: decapsulating with another recipient's key yields an unrelated secret (ML-KEM implicit rejection), so the AEAD fails", undefined, recipient2.secret);
neg("stripped-sender", (({ senderId, senderSig, ...r }) => r)(E2v), S2_AAD, null, rx(AEAD), "§5.2 D8: senderId is in the key derivation, so an unsigned copy of a signed envelope does not decrypt");
neg("sender-mismatch", E2v, S2_AAD, MAL, rx("sender mismatch"), "§5.2");
{ const re = stripSig(E2v); re.senderId = "mallory"; re.senderSig = edSign(mallory.priv, SENDER_TAG + jcs(re)); neg("re-signed-as-another-sender", re, S2_AAD, MAL, rx(AEAD), "§5.2 D8: a VALID signature by mallory over the stolen envelope passes the signature check, and then the AEAD fails because the key is bound to the original sender id"); }
{ const re = stripSig(E2v); re.senderId = "trust-root"; re.senderSig = edSign(mallory.priv, SENDER_TAG + jcs(re)); neg("signed-as-trust-root", re, S2_AAD, { id: "trust-root", pubB64: mallory.pubB64 }, rx("sender mismatch"), "§1.3 / §5.2: `trust-root` is a reserved name and never a seal sender; open() refuses it as `sender mismatch` even when expectedSender names it and the signature verifies under the supplied key (seal() refuses to emit it)"); }
neg("sender-sig-pad-bits", { ...E2v, senderSig: setPadBits(E2v.senderSig) }, S2_AAD, SND, rx("sender signature invalid"), "§1.2 on senderSig");
neg("sender-sig-from-another-envelope", { ...E2v, senderSig: S4.envelope.senderSig }, S2_AAD, SND, rx("sender signature invalid"), "§5.2");
neg("expected-sender-on-unsigned", E1v, "ctx-1", SND, rx("expected a sender-signed envelope"), "§5.2");
neg("signed-without-expected-sender", E2v, S2_AAD, null, rx("sender-signed envelope: expectedSender is required"), "§5.2: never silently unauthenticated");
neg("data-tampered", { ...E1v, data: flipLastByte(E1v.data) }, "ctx-1", null, rx(AEAD), "§5.2 integrity");
neg("tag-tampered", { ...E1v, tag: flipLastByte(E1v.tag) }, "ctx-1", null, rx(AEAD), "§5.2 integrity");
neg("iv-tampered", { ...E1v, iv: flipLastByte(E1v.iv) }, "ctx-1", null, rx(AEAD), "§5.2 integrity");
neg("ct-tampered", { ...E1v, ct: flipLastByte(E1v.ct) }, "ctx-1", null, rx(AEAD), "§5.2: a changed ML-KEM ciphertext decapsulates to an unrelated secret (implicit rejection) and is also a KDF input");
neg("epk-tampered", { ...E1v, epk: flipLastByte(E1v.epk) }, "ctx-1", null, ".", "§5.2: a changed ephemeral key changes ssX and the KDF input (or is refused by the X25519 decoder); open() must throw", "the exact message depends on the X25519 implementation; observedReferenceError records the reference's");
neg("epk-all-zero", { ...E1v, epk: b64(new Uint8Array(32)) }, "ctx-1", null, "^x25519: degenerate shared secret$", "§5.1 step 2: a low-order peer MUST be refused with the single message `x25519: degenerate shared secret` (the platform's own refusal is mapped to it)", "the message is normative (§5.1 step 2 / §5.2)");
neg("epk-and-ct-from-another-envelope", { ...E1v, epk: S3.envelope.epk, ct: S3.envelope.ct }, "ctx-1", null, rx(AEAD), "§5.2: mixing the key-establishment of one envelope with the ciphertext of another");
const SEAL = {
  vector: "seal", pcmc: "v0.2", spec: ["§5.1", "§5.2", "§5.3", "§1.4 seal tags", "§1.6 lengths"],
  construction: {
    header: SEAL_HEADER_JCS,
    context: "utf8('PCMC/v2/seal|' + header + '|' + senderId + '|') || aadBytes  (senderId = '' when unsigned); it is BOTH the HKDF info and the AES-GCM AAD",
    kdf: "key = HKDF-SHA-256( ikm = ssM || ssX || ctM || epk || recipientXPub || recipientMlkemPub, salt = utf8('PCMC/v2/seal-salt|'), info = context, L = 32 )",
    aead: "AES-256-GCM, 12-byte IV, 16-byte tag, AAD = context; data = base64(ciphertext) ('' for an empty plaintext)",
    senderSig: "Ed25519( senderKey, utf8('PCMC/v2/seal-sender|' + JCS(envelope without senderSig)) )",
    kemSeed: "kemSeedHex is the 32-byte randomness m of FIPS 203 ML-KEM.Encaps_internal; ssMHex is the resulting shared secret K",
    ephemeral: "ephemeralXPrivHex is the raw X25519 scalar (RFC 7748 input, clamped by the implementation); epk is its public key; ssXHex = X25519(ephemeral, recipientXPub)",
    envelope: "{ v:2, kem, aead, ct, epk, iv, tag, data } (+ senderId, senderSig); strict base64; aad is never stored",
  },
  proves: "the byte-exact context, HKDF inputs and output, ciphertext, tag and sender signature for these inputs, and that open() refuses each malformed or tampered envelope for the stated reason",
  doesNotProve: "the security of ML-KEM-768 / X25519 / AES-256-GCM; forward secrecy (none against loss of the recipient key); context commitment against a malicious sender (none, §5.3); replay protection (the application's, §7.2)",
  recipient: KEYS.sealRecipient,
  recipient2: { name: "seal-recipient-2", mlkemSeedHex: seedHexOf("ml-kem-768/seal-recipient-2"), xPrivHex: seedHexOf("x25519/seal-recipient-2"), pubB64: recipient2.pubB64, note: "a second recipient, used only by the wrong-recipient negative" },
  vectors: [S1, S2, S3, S4, S5],
  decryptOnly: [decryptOnly(DO1, null), decryptOnly(DO2, mallory)],
  negatives: NEG,
};

// =============================================================================
// ids.json agentIds — asserted through verifyPins (the only place the reserved name is enforced)
// =============================================================================
for (const it of AGENT_ID_ITEMS) {
  const p = clone(pinsN1base); p.agentPubs = {}; p.agentPubs[it.value] = stranger.pubB64;
  const r = verifyPins(p);
  expect(r.ok === it.validAgentId, `agentId ${JSON.stringify(it.value)} should be ${it.validAgentId}: ${r.why}`);
  if (!r.ok) expect(r.why === "pins: bad agentPubs", `agentId ${JSON.stringify(it.value)} why ${r.why}`);
}

// =============================================================================
// file objects, VECTORS.md, write
// =============================================================================
const JCS_FILE = {
  vector: "jcs", pcmc: "v0.2", spec: ["§1.1", "§1.7", "RFC 8785"],
  rules: { canonical: "RFC 8785: members sorted by UTF-16 code units; numbers per ECMAScript Number::toString; strings escaped as JSON.stringify does (short escapes for \\b \\f \\n \\r \\t \\\" \\\\, lowercase \\u00xx for other controls below U+0020, everything else raw including U+007F, U+2028, U+2029 and non-BMP characters)", parseCanonical: "accepts a text iff it is a JSON object text of at most 1,000,000 characters AND jcs(parse(text)) === text; a strict parser (no duplicate members, no NaN/Infinity, no lone surrogates) must be used", lone_surrogates: "MUST be rejected (RFC 8785 §3.2.2.2 note; spec §1.1, §6.6)" },
  fields: { inputText: "the JSON text under test", jcs: "jcs(parse(inputText)) when the text parses and canonicalises, else null", parseCanonicalAccepts: "whether parseCanonical(inputText) accepts (object texts that are already canonical)", reject: "true when the text must be refused by jcs/parseCanonical", scope: "'jcs-only' items are non-object values: jcs() canonicalises them, parseCanonical never accepts them" },
  proves: "the canonical form of each input under RFC 8785 as the reference implements it, including the ECMAScript number grammar and UTF-16 member ordering",
  doesNotProve: "conformance on inputs not listed; a verifier in another language must still implement the full RFC",
  items: JCS_ITEMS,
};
const B64_FILE = { vector: "b64", pcmc: "v0.2", spec: ["§1.2"], rule: "accept iff: non-empty, length % 4 == 0, at most 2^24 characters, alphabet [A-Za-z0-9+/] with '=' only as the last one or two characters, AND re-encoding the decoded bytes reproduces the input exactly (so non-zero pad bits, base64url, whitespace, over-padding and interior '=' are rejected). decodedHex is the decoding of accepted inputs.", proves: "the accept/reject boundary of the strict rule on these probes", doesNotProve: "the MAX_B64_CHARS bound (not probed: a 16 Mi-character string is not a sensible vector file)", items: B64_ITEMS };
const IDS_FILE = { vector: "ids", pcmc: "v0.2", spec: ["§1.3", "§4.3"], idRule: "^[A-Za-z0-9._-]{1,64}$ matched against the WHOLE string, case-sensitive", reserved: "trust-root names the trust-root principal; it is never an agentPubs key, toAgent, caller or seal sender", resourceRule: "'*' only on a root GRANT; otherwise ^SEG(/SEG)*$ with SEG = [A-Za-z0-9._-]+, at most 512 characters and 32 segments, no segment exactly '.' or '..'", coversRule: "covers(child, parent) iff parent === '*' or child === parent or child starts with parent + '/'", proves: "the id/resource grammar boundaries and the segment-boundary semantics of covers()", doesNotProve: "anything about authority (authz.json does)", ids: ID_ITEMS, agentIds: { note: "checked through verifyPins with agentPubs = { <value>: <a valid key> }; the reserved name and malformed ids give `pins: bad agentPubs`", items: AGENT_ID_ITEMS }, resources: RESOURCE_ITEMS, covers: COVERS_ITEMS };
const JSON_FILES = [
  ["jcs.json", stableJson(JCS_FILE)], ["b64.json", stableJson(B64_FILE)], ["ids.json", stableJson(IDS_FILE)], ["keys.json", stableJson(KEYS)],
  ["entry-hash.json", stableJson(ENTRY_HASH)], ["anchor-hash.json", stableJson(ANCHOR_HASH)],
  ["log-vector-1/pins.json", LOG_TEXTS.pins], ["log-vector-1/entries.json", LOG_TEXTS.entries], ["log-vector-1/anchors.json", LOG_TEXTS.anchors], ["log-vector-1/mutations.json", stableJson(MUTATIONS_FILE)],
  ["grant-sig.json", stableJson(GRANT_SIG)], ["authz.json", stableJson(AUTHZ)], ["detector.json", stableJson(DETECTOR)], ["seal.json", stableJson(SEAL)],
];
const FILE_DOCS = {
  "jcs.json": [JCS_FILE.proves, JCS_FILE.doesNotProve], "b64.json": [B64_FILE.proves, B64_FILE.doesNotProve], "ids.json": [IDS_FILE.proves, IDS_FILE.doesNotProve], "keys.json": [KEYS.proves, KEYS.doesNotProve],
  "entry-hash.json": [ENTRY_HASH.proves, ENTRY_HASH.doesNotProve], "anchor-hash.json": [ANCHOR_HASH.proves, ANCHOR_HASH.doesNotProve],
  "log-vector-1/pins.json": ["the pins of n1 (minEpoch 2, knownHead at seq 9) and n2 (knownHead at seq 2)", "nothing on its own"], "log-vector-1/entries.json": ["9 entries of n1 (CLAIM/GRANT/REVOKE, non-ASCII body at seq 4) and 2 of n2", "nothing on its own"], "log-vector-1/anchors.json": ["4 anchors of n1 over 2 epochs (A2 closes epoch 1; w3 misses A2 and catches up at A3) and 1 of n2", "nothing on its own"], "log-vector-1/mutations.json": [MUTATIONS_FILE.proves, MUTATIONS_FILE.doesNotProve],
  "grant-sig.json": [GRANT_SIG.proves, GRANT_SIG.doesNotProve], "authz.json": [AUTHZ.proves, AUTHZ.doesNotProve], "detector.json": [DETECTOR.proves, DETECTOR.doesNotProve], "seal.json": [SEAL.proves, SEAL.doesNotProve],
};
const md = [];
md.push("# PCMC v0.2 test vectors (design §6.6)", "",
  "Generated by `test/gen-vectors.mjs` from FIXED seeds through the public API of `src/pcmc.mjs` and `src/seal.mjs`; byte-identical on every run.",
  "Re-verify with `node test/check-vectors.mjs` (Node, through the public API, from the JSON alone) and `python -I test/verify_vectors.py test/vectors` (Python 3.12 + `cryptography`; independent implementations of JCS, strict base64, hashing, Ed25519, X25519, HKDF, AES-GCM; ML-DSA-65 / ML-KEM-768 items are SKIPPED and say so).", "",
  "## What these vectors prove, and do not", "",
  "PCMC is a COMPOSITION of standardized primitives (SHA-256, Ed25519, ML-DSA-65, ML-KEM-768, X25519, HKDF-SHA-256, AES-256-GCM), not a new primitive, and not \"unhackable\". A passing vector run proves that an implementation reproduces the bytes and decisions listed here on the cases listed here — nothing more: not that the protocol is secure, not that these cases are exhaustive, not that any other input is handled correctly. The negative cases each violate ONE rule and sit next to a positive control on the same code path.", "",
  "| file | proves | does not prove |", "|---|---|---|");
for (const [name] of JSON_FILES) md.push(`| \`${name}\` | ${FILE_DOCS[name][0]} | ${FILE_DOCS[name][1]} |`);
md.push("", "## Encodings, lengths, modes, literals (normative, §1)", "",
  "- Canonical JSON: RFC 8785 (JCS); every signed or hashed JSON text is stored verbatim and verified over the stored bytes; `parseCanonical` = strict parse + `jcs(o) === s`. Lone surrogates are an error.",
  "- Hashes: SHA-256, lowercase hex, over UTF-8 bytes of string preimages (entries, anchors) or raw bytes (rotation commitment, key digests here).",
  "- Base64: strict (standard alphabet, canonical padding, re-encoding reproduces the input, at most 2^24 characters). Keys and signatures are RAW algorithm bytes: Ed25519 pub 32 B / sig 64 B; ML-DSA-65 pub 1952 B / sig 3309 B; ML-KEM-768 pub 1184 B / ct 1088 B; X25519 pub 32 B; seal recipient pub 1216 B (ML-KEM pub || X25519 pub); AES-GCM IV 12 B, tag 16 B.",
  "- Ed25519 public keys must also decode per RFC 8032 §5.1.3 and must not be small-order (`keys.json` edPubValidity).",
  "- Ids: `^[A-Za-z0-9._-]{1,64}$` (fullmatch). Reserved: `trust-root`. Strict integers: `1 .. 2^53-1`. Hex digests: `^[0-9a-f]{64}$`.",
  "- ML-DSA-65: FIPS 204 pure mode, EMPTY context string; the vectors use DETERMINISTIC signing (rnd = 32 zero bytes, `extraEntropy:false`); verification is identical for hedged signatures. ML-KEM-768: FIPS 203. X25519: RFC 7748. HKDF: RFC 5869 / SHA-256, L = 32.",
  "- Domain tags: `PCMC/v2/entry|`, `PCMC/v2/entry-sig|`, `PCMC/v2/anchor|`, `PCMC/v2/anchor-ed|`, `PCMC/v2/anchor-node|`, `PCMC/v2/anchor-witness|`, `PCMC/v2/next-epoch-key|`, `PCMC/v2/grant|`, `PCMC/v2/revoke|`, `PCMC/v2/authz-request|`, `PCMC/v2/seal|`, `PCMC/v2/seal-salt|`, `PCMC/v2/seal-sender|`.",
  "- Genesis literals: entry `GENESIS::<run>::<nodeId>`; anchor `GENESIS-ANCHOR::<run>::<nodeId>`.",
  `- Seal header literal: \`${SEAL_HEADER_JCS}\`.`, "",
  "## Seeds (every secret in these vectors)", "",
  "One seed is not derived by the rule below: `keys.json` item `rfc8032-test1` uses the PUBLISHED RFC 8032 §7.1 TEST 1 private key `9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60` as a known-answer test of the Ed25519 implementation. Bounds that the vectors do not probe: `MAX_B64_CHARS = 2^24` (strict base64 input length) and the `parseCanonical` text bound of 1,000,000 characters (§1.7); both are stated here so a re-implementation can pick them up.", "",
  "`seedBytes(label, n)` = the first `n` bytes of `sha256(\"PCMC/v0.2/vectors/seed|\" + label) || sha256(\"PCMC/v0.2/vectors/seed|\" + label + \"|1\")`. Ed25519 seeds are RFC 8032 private keys (32 B); ML-DSA-65 seeds are the 32-byte xi of FIPS 204 KeyGen; the ML-KEM-768 recipient seed is d||z (64 B) of FIPS 203 KeyGen; X25519 private scalars are 32 B; `seal/<name>/ml-kem-m` is the encapsulation randomness m (32 B); `seal/<name>/iv` is the 12-byte IV; `seal/<name>/x25519-ephemeral` is the ephemeral scalar. Nonces of authz requests are the first 16 bytes of `sha256(\"PCMC/v0.2/vectors/nonce|\" + name)`, base64. These seeds are PUBLIC and must never be used for real keys.", "",
  "| label | bytes | hex |", "|---|---|---|");
for (const s of SEEDS) md.push(`| \`${s.label}\` | ${s.bytes} | \`${s.hex}\` |`);
md.push("", "## Principals of log-vector-1 / authz / detector", "",
  `- run \`${RUN}\`; nodes \`n1\` (9 entries, 4 anchors, epochs 1-2), \`n2\` (2 entries, 1 anchor), \`n3\` (authz.json: 27 entries, 1 anchor, append policy OFF).`,
  "- trust root `trust-root`; agents `orchestrator`, `worker`, `auditor`, `mallory` (registered in every pins); `stranger` is never registered.",
  "- witnesses `w1`, `w2`, `w3` with k = 2 (2k > n), tofu OFF, `trustOrigin` configured for n1/n2/n3. w3 is offline for n1's A2 and catches up at A3.", "",
  "## Mutation grammar (log-vector-1/mutations.json)", "",
  "Ops apply to a deep copy of the `n1` value of the named file (`pins` / `entries` / `anchors`): `set {target, path, value}` (an empty path replaces the whole value), `delete {target, path}` (splice for arrays), `insert {target, path, value}` (array splice at the index), `truncate {target, length}`, `replaceText {target, path, find, replace}` (first occurrence inside the string at `path`), and `fileText {file, find, replace, occurrence, occurrencesInFile}` which edits the FILE TEXT before parsing (the checker must see exactly `occurrencesInFile` occurrences of `find` and replace the `occurrence`-th). Paths are `[i]` / `.name` tokens. `whyRegex` is matched against `why[0]`.",
  "MAY-differ items (§1.1): a JavaScript verifier receiving the already-parsed object cannot distinguish `1.0` from `1` and MAY accept (`node`); a verifier that parses the text strictly sees a non-integer literal and rejects (`strictText`). Both are conformant.", "",
  "## Determinism", "",
  "No randomness, timestamps or environment data enter the generator: Ed25519 is deterministic by construction, ML-DSA-65 signs with `extraEntropy:false`, ML-KEM encapsulation and the X25519 ephemeral come from seeds, the IV is a seed, JSON is emitted with `JSON.stringify(v, null, 2)`. Running the generator twice against the SAME reference must yield byte-identical files; `check-vectors.mjs` recomputes nothing from seeds (it verifies), the generator is the only producer. Scope of the statement: the 14 JSON files are a function of the seeds and the specification; this document's \"Known divergences\" section is a probe of the reference's behaviour at generation time, so it (and only it) changes when the reference changes — re-run the generator whenever `src/` changes and ship its output.", "");
md.push("## Known divergences between the specification and the reference at generation time", "");
if (divergences.length === 0) md.push("None found: every hand-written expectation in the generator agreed with the reference.");
for (const d of divergences) md.push(`- **${d.where}** — spec: ${d.spec} — code: ${d.code}`);
md.push("", "## Generator notes", "",
  "- The only import outside `../src` is `ml_kem768` from `@noble/post-quantum` (already the reference's dependency), used solely to read the ML-KEM shared secret of each seeded encapsulation so `seal.json` can publish `ssMHex` and the derived key; the generator asserts that the ciphertext it obtains equals the envelope's `ct`. Node's `crypto` is used for independent AES-GCM / X25519 cross-checks of the published intermediates.",
  "- Non-ASCII characters and `\\uXXXX` escape texts are built at runtime in the generator source so no editor can silently normalise them.",
  "- `scorer/` vectors are owned by the challenge harness and are not produced here.", "",
  "## File digests", "", "| file | sha256 | bytes |", "|---|---|---|");
for (const [name, text] of JSON_FILES) md.push(`| \`${name}\` | \`${sha256(text)}\` | ${Buffer.byteLength(text, "utf8")} |`);
md.push("");
const MD_TEXT = md.join("\n");
mkdirSync(join(OUT, "log-vector-1"), { recursive: true });
const OUTPUTS = [["VECTORS.md", MD_TEXT], ...JSON_FILES];
for (const [name, text] of OUTPUTS) {
  writeFileSync(join(OUT, name), text, "utf8");
  console.log(`${name.padEnd(32)} sha256 ${sha256(text)}  ${String(Buffer.byteLength(text, "utf8")).padStart(8)} B`);
}
console.log(`gen-vectors: wrote ${OUTPUTS.length} files to ${OUT}; ${MUTATIONS.length} mutations, ${JCS_ITEMS.length} jcs items, ${B64_ITEMS.length} b64 probes, ${DET_CASES.length} detector cases, ${TUPLES3.length + TUPLES1.length} authz tuples, ${SIGNED.length} signed requests, ${SEAL.vectors.length + SEAL.decryptOnly.length + NEG.length} seal items; ${divergences.length} known divergence(s)`);
for (const d of divergences) console.log(`  divergence: ${d.where}`);
