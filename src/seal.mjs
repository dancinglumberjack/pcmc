// =============================================================================
// PCMC seal v0.2 — post-quantum confidentiality (the "encryption" pillar)
// =============================================================================
// Hybrid KEM + AEAD from standardized primitives only:
//   * ML-KEM-768 / FIPS-203 + X25519 (fresh ephemeral per seal) -> two shared secrets
//   * HKDF-SHA-256 with a FIXED salt; ikm = ssM || ssX || ctM || epk || xPub || mlkemPub
//     (X-Wing / HPKE shape: the ciphertexts and both public keys are KDF inputs, not the salt)
//   * AES-256-GCM, 16-byte tag enforced, fresh 12-byte IV per message
// The context string  "PCMC/v2/seal|<header JCS>|<senderId>|" || aad  is BOTH the HKDF info and
// the AEAD AAD, so the key itself depends on the header, the sender identity and the caller's
// context; the AAD is caller-supplied on open and never stored. Optional sender authentication:
// Ed25519 over the envelope with the sender bound into the key, so stripping and re-signing an
// envelope as another sender yields an envelope that no longer decrypts (fail closed both ways).
//
// Honest scope: recipient-confidential + integrity-protected (HPKE base/auth analogue). No forward
// secrecy against loss of the recipient's long-term key; no post-compromise security; senderId is
// in clear. Confidentiality rests on the standardized ML-KEM / X25519 / AES-GCM (design §5, §7).
// =============================================================================

import { hkdfSync, createHmac, randomBytes, createCipheriv, createDecipheriv, generateKeyPairSync, createPublicKey, createPrivateKey, diffieHellman } from "node:crypto";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { jcs, ub64Strict, b64, edSign, edVerify, isId, utf8, TRUST_ROOT } from "./pcmc.mjs";

export const SEAL_HEADER = Object.freeze({ v: 2, kem: "ml-kem-768+x25519", aead: "aes-256-gcm" });
export const SEAL_HEADER_JCS = '{"aead":"aes-256-gcm","kem":"ml-kem-768+x25519","v":2}';
if (jcs(SEAL_HEADER) !== SEAL_HEADER_JCS) throw new Error("seal header literal drift");
export const SEAL_TAG = "PCMC/v2/seal|";
export const SEAL_SALT = Buffer.from("PCMC/v2/seal-salt|", "utf8");
export const SENDER_TAG = "PCMC/v2/seal-sender|";
export const SCHEMA_SEAL = Object.freeze({ envelope: ["v", "kem", "aead", "ct", "epk", "iv", "tag", "data"], signed: ["senderId", "senderSig"] });
export const SEAL_LEN = Object.freeze({ mlkemPub: 1184, mlkemCt: 1088, xPub: 32, iv: 12, tag: 16, ss: 32 });
const X_SPKI = Buffer.from("302a300506032b656e032100", "hex");
const X_PKCS8 = Buffer.from("302e020100300506032b656e04220420", "hex");
const hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const exactKeys = (o, keys) => o !== null && typeof o === "object" && !Array.isArray(o) && Object.keys(o).length === keys.length && keys.every((k) => hasOwn(o, k));

const rawXPub = (keyObj) => { const der = keyObj.export({ type: "spki", format: "der" }); return Buffer.from(der.subarray(der.length - SEAL_LEN.xPub)); };
const xPubKey = (raw) => createPublicKey({ key: Buffer.concat([X_SPKI, Buffer.from(raw)]), format: "der", type: "spki" });
const xPrivKey = (raw) => createPrivateKey({ key: Buffer.concat([X_PKCS8, Buffer.from(raw)]), format: "der", type: "pkcs8" });
const testHooksAllowed = () => process.env.PCMC_TEST_HOOKS === "1";
/**
 * aad: string (UTF-8) or bytes. Required: pass "" for none. A string must be well-formed Unicode: a
 * lone surrogate would be encoded as U+FFFD, so two different strings would yield one AAD (red-team
 * L6 nit); such a string is refused instead.
 */
export function aadBytes(aad) {
  if (typeof aad === "string") { if (!aad.isWellFormed()) throw new TypeError("aad must be well-formed Unicode (no lone surrogates)"); return Buffer.from(aad, "utf8"); }
  if (aad instanceof Uint8Array) return Buffer.from(aad);
  throw new TypeError('aad (string or bytes) is required; pass "" explicitly for none');
}
/** Context bytes = HKDF info = AEAD AAD. senderId is "" for an unsigned envelope. */
export const sealContext = (aad, senderId = "") => Buffer.concat([Buffer.from(SEAL_TAG + SEAL_HEADER_JCS + "|" + senderId + "|", "utf8"), aadBytes(aad)]);

/** Recipient keypair. pubB64 = base64( ML-KEM-768 pub (1184 B) || X25519 pub (32 B) ). Seeds are for test vectors. */
export function kemKeypair({ mlkemSeed, xPriv } = {}) {
  const m = ml_kem768.keygen(mlkemSeed);
  const x = xPriv ? { privateKey: xPrivKey(xPriv), publicKey: createPublicKey(xPrivKey(xPriv)) } : generateKeyPairSync("x25519");
  return { pubB64: b64(Buffer.concat([Buffer.from(m.publicKey), rawXPub(x.publicKey)])), secret: { mlkemSk: m.secretKey, mlkemPub: m.publicKey, x25519Priv: x.privateKey } };
}
function splitPub(pubB64) {
  const u = ub64Strict(pubB64);
  if (!u || u.length !== SEAL_LEN.mlkemPub + SEAL_LEN.xPub) throw new Error("bad recipient public key");
  return { mlkemPub: Buffer.from(u.subarray(0, SEAL_LEN.mlkemPub)), xPub: Buffer.from(u.subarray(SEAL_LEN.mlkemPub)) };
}
function x25519(priv, peerRaw) {
  let ss;
  try { ss = diffieHellman({ privateKey: priv, publicKey: xPubKey(peerRaw) }); } // Node/OpenSSL refuse low-order peers
  catch (e) { if (e?.code === "ERR_OSSL_FAILED_DURING_DERIVATION" || /derivation/.test(String(e?.message))) throw new Error("x25519: degenerate shared secret"); throw e; }
  if (ss.length !== SEAL_LEN.ss || ss.every((x) => x === 0)) throw new Error("x25519: degenerate shared secret"); // belt and braces
  return ss;
}
/**
 * RFC 5869 HKDF-SHA-256 (Extract then Expand) over HMAC. Node's hkdfSync caps `info` at 1024 bytes, which
 * turned a long caller aad into a RangeError at seal() AND open() (test-suite S13); the context has no
 * length limit here. Byte-identical to hkdfSync wherever both are defined (checked at module load).
 */
export function hkdfSha256(ikm, salt, info, L = 32) {
  const prk = createHmac("sha256", salt).update(ikm).digest();
  let t = Buffer.alloc(0), okm = Buffer.alloc(0);
  for (let i = 1; okm.length < L; i++) { t = createHmac("sha256", prk).update(Buffer.concat([t, info, Buffer.from([i])])).digest(); okm = Buffer.concat([okm, t]); }
  return okm.subarray(0, L);
}
{ const ikm = Buffer.from("PCMC hkdf self-check ikm"), info = Buffer.from("PCMC/v2/seal|self-check|"); if (!hkdfSha256(ikm, SEAL_SALT, info, 32).equals(Buffer.from(hkdfSync("sha256", ikm, SEAL_SALT, info, 32)))) throw new Error("HKDF implementation drift"); }
/** key = HKDF-SHA256( ikm = ssM||ssX||ctM||epk||xPub||mlkemPub, salt = SEAL_SALT, info = context, 32 ) */
export function deriveSealKey({ ssM, ssX, ctM, epk, xPub, mlkemPub, context }) {
  const ikm = Buffer.concat([ssM, ssX, ctM, epk, xPub, mlkemPub].map((x) => Buffer.from(x)));
  return hkdfSha256(ikm, SEAL_SALT, context, 32);
}

/**
 * seal(recipientPubB64, plaintext, aad, { sender?, test? }) -> envelope
 *   { v, kem, aead, ct, epk, iv, tag, data }  plus { senderId, senderSig } when sender = { id, priv } is given.
 * aad (string|bytes) is REQUIRED and is NOT stored. `test` = { iv, kemSeed, xPriv } is honored only
 * when PCMC_TEST_HOOKS=1 (reproducible vectors); it is an error otherwise.
 */
export function seal(recipientPubB64, plaintext, aad, { sender = null, test = null } = {}) {
  if (!(plaintext instanceof Uint8Array || typeof plaintext === "string")) throw new TypeError("plaintext must be a string or bytes");
  const pt = plaintext instanceof Uint8Array ? Buffer.from(plaintext) : Buffer.from(plaintext, "utf8");
  if (test && !testHooksAllowed()) throw new Error("test hooks are disabled (set PCMC_TEST_HOOKS=1 only for vectors)");
  if (sender && (!isId(sender.id) || sender.id === TRUST_ROOT || !sender.priv)) throw new TypeError("sender must be { id, priv }");
  const senderId = sender ? sender.id : "";
  const context = sealContext(aad, senderId);
  const { mlkemPub, xPub } = splitPub(recipientPubB64);
  const { cipherText: ctM, sharedSecret: ssM } = test?.kemSeed ? ml_kem768.encapsulate(mlkemPub, test.kemSeed) : ml_kem768.encapsulate(mlkemPub);
  const eph = test?.xPriv ? { privateKey: xPrivKey(test.xPriv), publicKey: createPublicKey(xPrivKey(test.xPriv)) } : generateKeyPairSync("x25519");
  const epk = rawXPub(eph.publicKey);
  const ssX = x25519(eph.privateKey, xPub);
  const key = deriveSealKey({ ssM, ssX, ctM, epk, xPub, mlkemPub, context });
  const iv = test?.iv ? Buffer.from(test.iv) : randomBytes(SEAL_LEN.iv);
  if (iv.length !== SEAL_LEN.iv) throw new Error("iv must be 12 bytes");
  const c = createCipheriv("aes-256-gcm", key, iv, { authTagLength: SEAL_LEN.tag });
  c.setAAD(context);
  const data = Buffer.concat([c.update(pt), c.final()]);
  const env = { ...SEAL_HEADER, ct: b64(ctM), epk: b64(epk), iv: b64(iv), tag: b64(c.getAuthTag()), data: b64(data) };
  if (sender) { env.senderId = sender.id; env.senderSig = edSign(sender.priv, SENDER_TAG + jcs(env)); }
  return env;
}

/**
 * open(recipientSecret, envelope, aad, { expectedSender? }) -> Buffer plaintext. recipientSecret is
 * kemKeypair().secret; expectedSender is { id, pubB64 } (an Ed25519 public key in strict base64). Throws on:
 * bad aad, bad recipient secret, schema, header, lengths, wrong key, any tampering, wrong AAD, truncated tag,
 * a sender-signed envelope opened without expectedSender, expectedSender given but envelope unsigned,
 * wrong/invalid/reserved sender — in that order (spec §5.2).
 */
export function open(recipientSecret, sealed, aad, { expectedSender = null } = {}) {
  const context0 = aadBytes(aad); // validates aad early
  if (!(recipientSecret && typeof recipientSecret === "object" && recipientSecret.mlkemSk instanceof Uint8Array && recipientSecret.mlkemPub instanceof Uint8Array && recipientSecret.mlkemPub.length === SEAL_LEN.mlkemPub && recipientSecret.x25519Priv && typeof recipientSecret.x25519Priv === "object")) throw new TypeError("bad recipient secret (expected kemKeypair().secret)");
  const signed = sealed !== null && typeof sealed === "object" && hasOwn(sealed, "senderId");
  if (!exactKeys(sealed, signed ? [...SCHEMA_SEAL.envelope, ...SCHEMA_SEAL.signed] : SCHEMA_SEAL.envelope)) throw new Error("malformed envelope");
  for (const k of Object.keys(SEAL_HEADER)) if (sealed[k] !== SEAL_HEADER[k]) throw new Error(`unsupported header field ${k}`);
  const ctM = ub64Strict(sealed.ct), epk = ub64Strict(sealed.epk), iv = ub64Strict(sealed.iv), tag = ub64Strict(sealed.tag);
  const data = sealed.data === "" ? new Uint8Array(0) : ub64Strict(sealed.data);
  if (!ctM || ctM.length !== SEAL_LEN.mlkemCt || !epk || epk.length !== SEAL_LEN.xPub || !iv || iv.length !== SEAL_LEN.iv || !tag || tag.length !== SEAL_LEN.tag || !data) throw new Error("malformed envelope");
  if (signed && !expectedSender) throw new Error("sender-signed envelope: expectedSender is required");
  if (expectedSender) {
    if (!signed) throw new Error("expected a sender-signed envelope");
    if (!isId(sealed.senderId) || sealed.senderId === TRUST_ROOT || sealed.senderId !== expectedSender.id) throw new Error("sender mismatch"); // trust-root is reserved (§1.3): seal() never emits it, open() never accepts it, whatever expectedSender names
    const { senderSig, ...rest } = sealed;
    if (!edVerify(expectedSender.pubB64, SENDER_TAG + jcs(rest), senderSig)) throw new Error("sender signature invalid");
  }
  const context = sealContext(context0, signed ? sealed.senderId : "");
  const ssM = ml_kem768.decapsulate(ctM, recipientSecret.mlkemSk);
  const ssX = x25519(recipientSecret.x25519Priv, epk);
  const xPub = rawXPub(createPublicKey(recipientSecret.x25519Priv));
  const key = deriveSealKey({ ssM, ssX, ctM, epk, xPub, mlkemPub: recipientSecret.mlkemPub, context });
  const d = createDecipheriv("aes-256-gcm", key, Buffer.from(iv), { authTagLength: SEAL_LEN.tag });
  d.setAAD(context);
  d.setAuthTag(Buffer.from(tag));
  return Buffer.concat([d.update(Buffer.from(data)), d.final()]); // .final() throws if the tag fails
}
