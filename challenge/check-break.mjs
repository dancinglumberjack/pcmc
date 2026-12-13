// =============================================================================
// PCMC v0.2 challenge -- check-break.mjs  (the public adjudicator CLI; design section 6.4)
// =============================================================================
//   node challenge/check-break.mjs <submission.json>   score one submission: ONE JSON object on stdout, exit 0
//   node challenge/check-break.mjs --digest            verify the pin, print { target, bytes }; exit 0 (1 if the pin fails)
//   node challenge/check-break.mjs --help              usage on stdout, exit 0
//
// Reads challenge/target.json (resolved from this file's folder, so the cwd does not matter), computes
// SHA-256 over the file's BYTES and refuses to score unless it equals TARGET_SHA256 below (exit 1,
// "harness misconfigured"; also exit 1 when the file cannot be read or the constant is still the
// placeholder). Usage errors -- wrong argument count, an unknown flag, an unreadable submission path --
// exit 2 with the usage text on stderr. A scored submission prints { outcome, severity, detail, target }
// and exits 0 whatever the outcome: the exit code never encodes the verdict, so a wrapper cannot mistake a
// crash for a "none". A submission file that is not valid JSON, or that is larger than
// HARNESS_LIMITS.maxSubmissionBytes (checked with stat BEFORE the file is read; design 7.2), is scored
// `malformed` (exit 0). Reporting a break = attaching the submission file and this output to a public issue; the maintainers re-run this
// same command.
//
// TEST HOOK (self-test only): with PCMC_TEST_HOOKS=1, PCMC_TARGET_PATH overrides the PATH of the target
// file so selftest-scorer.mjs can spawn this CLI against a tampered or missing copy and observe exit 1.
// The digest pin is enforced on the override exactly as on the real file; PCMC_TARGET_PATH set WITHOUT
// the hook is itself exit 1 (a stray override must never pass unnoticed). Nothing lets a caller skip the
// digest check or substitute the constant.
//
// WHAT THIS FILE PROVES: that the verdict printed was computed by challenge/scorer.mjs against the exact
// published target (digest-pinned), with the reference verifiers in src/. WHAT IT DOES NOT PROVE: anything
// beyond the one submission scored. Pins come only from the target; a submission's own pins are ignored.
//
// Submission kinds (6.2):
//   { "kind":"log", "entries":[...], "anchors":[...] }
//   { "kind":"authz", "requestJson":"...", "sigB64":"..." }   or   { "kind":"authz", "capId", "resource", "scope", "caller" }
//   { "kind":"anchors", "a": <anchor>, "b": <anchor>, "logs"?: [[...], ...] }
//   { "kind":"attribution", "anchors":[...], "logs"?: [[...], ...], "pinsOf"?: "<nodeId>" }
//   { "kind":"seal", "secretHex": "<96 lowercase hex chars>" }
// =============================================================================

import { readFileSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join, resolve } from "node:path";
import { createHash } from "node:crypto";
import { score, SEVERITY, HARNESS_LIMITS } from "./scorer.mjs";

// SHA-256 of the bytes of challenge/target.json as committed. Filled once, after generate-target.mjs ran.
export const TARGET_SHA256 = "8e484cbdcbdf265d8b1c14ad412dd2ca36dbdc7b2122d925fd4b8f810d3ec5bd";
export const TARGET_PATH = join(dirname(fileURLToPath(import.meta.url)), "target.json");
export const sha256Bytes = (bytes) => createHash("sha256").update(bytes).digest("hex");
const testHooksAllowed = () => process.env.PCMC_TEST_HOOKS === "1";

function harness(msg) { const e = new Error("harness misconfigured: " + msg); e.code = "harness"; return e; }
/** targetPath(): TARGET_PATH, or the PCMC_TARGET_PATH override when PCMC_TEST_HOOKS=1; throws (harness) if the override is set without the hook. */
export function targetPath() {
  const o = process.env.PCMC_TARGET_PATH;
  if (o === undefined || o === "") return TARGET_PATH;
  if (!testHooksAllowed()) throw harness("PCMC_TARGET_PATH is set but test hooks are disabled (set PCMC_TEST_HOOKS=1 only for the self-test); unset it to score against the pinned target");
  return resolve(o);
}
/** loadPinnedTarget({ path?, pinned? }) -> { target, digest, bytes, path } or throws Error with .code = "harness". */
export function loadPinnedTarget({ path = targetPath(), pinned = TARGET_SHA256 } = {}) {
  let bytes;
  try { bytes = readFileSync(path); } catch (e) { throw harness(`cannot read ${path}: ${e.message}`); }
  const digest = sha256Bytes(bytes);
  if (!/^[0-9a-f]{64}$/.test(pinned) || /^0{64}$/.test(pinned)) throw harness("TARGET_SHA256 is not pinned (still the placeholder)");
  if (digest !== pinned) throw harness(`target.json sha256 ${digest} does not equal the pinned TARGET_SHA256 ${pinned}`);
  let target;
  try { target = JSON.parse(bytes.toString("utf8")); } catch (e) { throw harness(`target.json is not JSON: ${e.message}`); }
  return { target, digest, bytes: bytes.length, path };
}

const USAGE = [
  "usage: node challenge/check-break.mjs <submission.json>   score one submission (one JSON object on stdout; exit 0 whatever the outcome)",
  "       node challenge/check-break.mjs --digest            verify the pin and print { target, bytes } (exit 0; 1 if the pin fails)",
  "       node challenge/check-break.mjs --help              this text (exit 0)",
  "exit codes: 0 = scored / printed; 1 = harness misconfigured (target.json missing, unreadable or not equal to TARGET_SHA256); 2 = usage error",
].join("\n");
function usage(msg) { if (msg) console.error(msg); console.error(USAGE); process.exit(2); }
function invokedDirectly() {
  if (!process.argv[1]) return false;
  const a = resolve(process.argv[1]), b = fileURLToPath(import.meta.url);
  return process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
}

function main(argv) {
  const args = argv.slice(2);
  if (args.length === 1 && (args[0] === "--help" || args[0] === "-h")) { console.log(USAGE); process.exit(0); }
  if (args.length === 1 && args[0] === "--digest") {
    try { const { digest, bytes } = loadPinnedTarget(); console.log(JSON.stringify({ target: digest, bytes }, null, 2)); process.exit(0); }
    catch (e) { console.error(e.message); process.exit(1); }
  }
  if (args.length !== 1 || /^-/.test(args[0])) usage(args.length ? `expected exactly one submission path, got ${JSON.stringify(args)}` : null);
  let loaded;
  try { loaded = loadPinnedTarget(); } catch (e) { console.error(e.message); process.exit(1); }
  const subPath = resolve(args[0]);
  let st;
  try { st = statSync(subPath); if (!st.isFile()) throw new Error("not a regular file"); } catch (e) { usage(`cannot read submission ${JSON.stringify(args[0])}: ${e.message}`); }
  let verdict;
  if (st.size > HARNESS_LIMITS.maxSubmissionBytes) {
    verdict = { outcome: "malformed", severity: SEVERITY.malformed, detail: `submission file is ${st.size} bytes; the harness bound is ${HARNESS_LIMITS.maxSubmissionBytes} bytes (design 7.2: callers bound their inputs; no listed break needs more)` };
  } else {
    let text;
    try { text = readFileSync(subPath, "utf8"); } catch (e) { usage(`cannot read submission ${JSON.stringify(args[0])}: ${e.message}`); }
    try {
      const submission = JSON.parse(text.charCodeAt(0) === 0xfeff ? text.slice(1) : text); // tolerate a UTF-8 BOM
      verdict = score(loaded.target, submission);
    } catch (e) {
      verdict = { outcome: "malformed", severity: SEVERITY.malformed, detail: "submission is not valid JSON: " + String(e && e.message).slice(0, 400) };
    }
  }
  console.log(JSON.stringify({ outcome: verdict.outcome, severity: verdict.severity, detail: verdict.detail, target: loaded.digest }, null, 2));
  process.exit(0);
}
if (invokedDirectly()) main(process.argv);
