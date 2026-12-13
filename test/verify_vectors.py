#!/usr/bin/env python3
# =============================================================================
# PCMC v0.2 -- INDEPENDENT test-vector verifier (design section 6.6)       test/verify_vectors.py
# =============================================================================
#     python -I test/verify_vectors.py test/vectors
# Python 3.12 + `cryptography` (44.x) only; stdlib json / hashlib / base64 / re.
#
# This file shares NO code with src/pcmc.mjs or src/seal.mjs. It re-implements, from the
# specification (docs/V0.2-DESIGN.md) alone: RFC 8785 canonical JSON including the ECMAScript
# number grammar and UTF-16 member ordering, the strict base64 rule, the RFC 8032 public-key
# decoding + small-order check, the entry chain, the anchor chain and epoch state machine
# (classical parts), the hop signatures, the complete authority policy of section 4, and the seal
# context / HKDF / AES-GCM stages. Ed25519, X25519, HKDF and AES-GCM come from `cryptography`.
#
# WHAT A PASS PROVES: that a second implementation, written from the spec, reproduces the bytes
# and decisions published in test/vectors/ for the cases listed there -- nothing more.
# WHAT IS SKIPPED, AND WHY: no FIPS 203 / FIPS 204 library is used, so ML-KEM-768 encapsulation /
# decapsulation and ML-DSA-65 key derivation / signatures are NOT checked. Every item that needs
# them prints SKIP with that reason; the log checks that pass are marked "classical rules only"
# (node ML-DSA signatures and witness quorums are not verified here). The equivocation detector
# needs ML-DSA to decide which anchors participate, so detector.json is skipped as a whole.
# PCMC is a composition of standardized primitives, not a new primitive, and not "unhackable".
# Exit status: 1 if any item FAILS (a malformed vector file is a FAIL of its section), else 0.
# =============================================================================
import sys, os, re, json, hashlib, base64, binascii, traceback

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature, InvalidTag

RAW = serialization.Encoding.Raw
RAWPUB = serialization.PublicFormat.Raw

# ---------------------------------------------------------------- reporting
COUNTS = {"PASS": 0, "FAIL": 0, "SKIP": 0}


def report(kind, name, detail=""):
    COUNTS[kind] += 1
    print(f"{kind:<5} {name}" + (f"  -- {detail}" if detail else ""))


def check(name, cond, detail=""):
    report("PASS" if cond else "FAIL", name, "" if cond else detail)


def skip(name, why):
    report("SKIP", name, why)


def section(title):
    print(f"\n== {title} ==")


def guarded(name, fn):
    """A section that raises (malformed vector file, unexpected shape) is a FAIL, never a crash."""
    try:
        fn()
    except Exception as e:  # noqa: BLE001 - we want every failure reported, not propagated
        tb = traceback.extract_tb(e.__traceback__)[-1]
        check(f"{name} (section)", False, f"raised {type(e).__name__}: {e} at line {tb.lineno}")


class NeedsPQ(Exception):
    """Raised where ML-KEM / ML-DSA would be required."""


# ---------------------------------------------------------------- strict JSON (RFC 8259 + spec 1.1)
class StrictJSONError(ValueError):
    pass


def _pairs(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise StrictJSONError("duplicate member " + repr(k))
        d[k] = v
    return d


def _const(name):
    raise StrictJSONError("non-JSON constant " + name)


def _wellformed(v):
    if isinstance(v, str):
        try:
            v.encode("utf-8")
        except UnicodeEncodeError:
            raise StrictJSONError("lone surrogate")
    elif isinstance(v, list):
        for x in v:
            _wellformed(x)
    elif isinstance(v, dict):
        for k, x in v.items():
            _wellformed(k)
            _wellformed(x)


def strict_parse(text):
    """json.loads with: duplicate members rejected, NaN/Infinity rejected, lone surrogates rejected,
    integers kept as int and non-integer literals as float (so 1.0 is distinguishable from 1)."""
    try:
        v = json.loads(text, object_pairs_hook=_pairs, parse_constant=_const)
    except StrictJSONError:
        raise
    except (ValueError, RecursionError) as e:
        raise StrictJSONError(str(e))
    _wellformed(v)
    return v


# ---------------------------------------------------------------- RFC 8785 JCS
def es_number(x):
    """ECMAScript Number::toString of the double nearest to x (RFC 8785 3.2.2.3)."""
    if isinstance(x, bool) or not isinstance(x, (int, float)):
        raise TypeError("JCS: not a number")
    try:
        f = float(x)  # JSON numbers are doubles: big integers round exactly as JavaScript rounds them
    except OverflowError:  # an integer literal beyond the double range is Infinity in JavaScript: non-finite
        raise ValueError("JCS: non-finite number")
    if f != f or f in (float("inf"), float("-inf")):
        raise ValueError("JCS: non-finite number")
    if f == 0.0:
        return "0"
    neg = f < 0
    r = repr(abs(f))  # shortest round-trip digits, like JavaScript
    if "e" in r:
        mant, exp = r.split("e")
        exp = int(exp)
    else:
        mant, exp = r, 0
    ip, _, fp = mant.partition(".")
    digits = ip + fp
    n = len(ip) + exp
    stripped = digits.lstrip("0")
    n -= len(digits) - len(stripped)
    digits = stripped.rstrip("0")
    k = len(digits)
    if k <= n <= 21:
        s = digits + "0" * (n - k)
    elif 0 < n <= 21:
        s = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        s = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        es = ("+" if e >= 0 else "-") + str(abs(e))
        s = (digits + "e" + es) if k == 1 else (digits[0] + "." + digits[1:] + "e" + es)
    return ("-" if neg else "") + s


_SHORT = {8: "\\b", 9: "\\t", 10: "\\n", 12: "\\f", 13: "\\r"}


def jcs_string(s):
    try:
        s.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("JCS: lone surrogate")
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif o < 0x20:
            out.append(_SHORT.get(o) or ("\\u%04x" % o))
        else:
            out.append(ch)  # U+007F, U+2028, U+2029 and all non-ASCII are emitted raw
    out.append('"')
    return "".join(out)


def jcs(v):
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, (int, float)):
        return es_number(v)
    if isinstance(v, str):
        return jcs_string(v)
    if isinstance(v, list):
        return "[" + ",".join(jcs(x) for x in v) + "]"
    if isinstance(v, dict):
        keys = sorted(v.keys(), key=lambda k: k.encode("utf-16-be"))  # UTF-16 code-unit order
        return "{" + ",".join(jcs_string(k) + ":" + jcs(v[k]) for k in keys) + "}"
    raise TypeError("JCS: unsupported type")


def parse_canonical(text, keys=None):
    if not isinstance(text, str) or len(text) > 1_000_000:
        return None
    try:
        o = strict_parse(text)
    except StrictJSONError:
        return None
    if not isinstance(o, dict):
        return None
    if keys is not None and (len(o) != len(keys) or set(o.keys()) != set(keys)):
        return None
    try:
        if jcs(o) != text:
            return None
    except (ValueError, TypeError):
        return None
    return o


# ---------------------------------------------------------------- strict base64, ids, resources
_B64_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}")


def ub64_strict(s):
    if not isinstance(s, str) or not s or len(s) > (1 << 24) or len(s) % 4:
        return None
    if _B64_RE.fullmatch(s) is None:
        return None
    try:
        raw = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None
    if base64.b64encode(raw).decode("ascii") != s:
        return None
    return raw


def b64(raw):
    return base64.b64encode(bytes(raw)).decode("ascii")


def is_b64_len(s, n):
    u = ub64_strict(s)
    return u is not None and len(u) == n


_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
_HEX64_RE = re.compile(r"[0-9a-f]{64}")
_SEG = r"[A-Za-z0-9._-]+"
_RES_RE = re.compile(_SEG + r"(?:/" + _SEG + r")*")
TRUST_ROOT = "trust-root"
VERSION = 2
TYPES = ("CLAIM", "GRANT", "REVOKE")


def is_id(s):
    return isinstance(s, str) and _ID_RE.fullmatch(s) is not None


def is_hex64(s):
    return isinstance(s, str) and _HEX64_RE.fullmatch(s) is not None


def is_int(n):
    return type(n) is int and 1 <= n <= 2**53 - 1


def is_resource(r, allow_wildcard=False):
    if r == "*":
        return allow_wildcard
    if not isinstance(r, str) or len(r) > 512 or _RES_RE.fullmatch(r) is None:
        return False
    segs = r.split("/")
    return len(segs) <= 32 and all(s not in (".", "..") for s in segs)


def covers(child, parent):
    return parent == "*" or child == parent or child.startswith(parent + "/")


def describe(v):
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, (int, float)):
        return repr(v) if isinstance(v, float) else str(v)
    if isinstance(v, str):
        return json.dumps(v[:32] + ("..." if len(v) > 32 else ""))
    if isinstance(v, list):
        return "array"
    return type(v).__name__


def exact_keys(o, keys):
    return isinstance(o, dict) and len(o) == len(keys) and set(o.keys()) == set(keys)


def sha256_hex(b):
    return hashlib.sha256(b).hexdigest()


def utf8(s):
    return s.encode("utf-8")


# ---------------------------------------------------------------- Ed25519 public-key validity (RFC 8032 5.1.3 + small order)
_P = 2**255 - 19
_D = (-121665 * pow(121666, -1, _P)) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def ed_decode(b):
    if len(b) != 32:
        return None
    y = int.from_bytes(b, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= _P:
        return None
    y2 = y * y % _P
    u = (y2 - 1) % _P
    v = (_D * y2 + 1) % _P
    v3 = v * v % _P * v % _P
    v7 = v3 * v3 % _P * v % _P
    x = u * v3 % _P * pow(u * v7 % _P, (_P - 5) // 8, _P) % _P
    vx2 = v * x % _P * x % _P
    if vx2 == (-u) % _P:
        x = x * _SQRT_M1 % _P
    elif vx2 != u:
        return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = (-x) % _P
    return (x, y)


def ed_add(p1, p2):  # affine twisted Edwards addition, a = -1 (complete formulas)
    x1, y1 = p1
    x2, y2 = p2
    t = _D * x1 % _P * x2 % _P * y1 % _P * y2 % _P
    x3 = (x1 * y2 + x2 * y1) % _P * pow((1 + t) % _P, -1, _P) % _P
    y3 = (y1 * y2 + x1 * x2) % _P * pow((1 - t) % _P, -1, _P) % _P
    return (x3, y3)


def is_ed_pub(s):
    raw = ub64_strict(s)
    if raw is None or len(raw) != 32:
        return False
    pt = ed_decode(raw)
    if pt is None:
        return False
    q = pt
    for _ in range(3):
        q = ed_add(q, q)
    return q != (0, 1)


def ed_pub_from_seed(seed):
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(RAW, RAWPUB)


def ed_sign(seed, msg):
    return Ed25519PrivateKey.from_private_bytes(seed).sign(msg)


def ed_verify(pub_b64, msg, sig_b64):
    if not is_ed_pub(pub_b64):
        return False
    pub = ub64_strict(pub_b64)
    sig = ub64_strict(sig_b64)
    if sig is None or len(sig) != 64:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


# ---------------------------------------------------------------- protocol constants (spec 1.4 - 1.6)
TAG = {
    "entry": "PCMC/v2/entry|", "entrySig": "PCMC/v2/entry-sig|", "anchorHash": "PCMC/v2/anchor|", "anchorEd": "PCMC/v2/anchor-ed|",
    "anchorNode": "PCMC/v2/anchor-node|", "anchorWitness": "PCMC/v2/anchor-witness|", "nextEpochKey": "PCMC/v2/next-epoch-key|",
    "grant": "PCMC/v2/grant|", "revoke": "PCMC/v2/revoke|", "authz": "PCMC/v2/authz-request|",
}
SCHEMA = {
    "entry": ["v", "seq", "run", "node", "type", "bodyJson", "prevHash", "hashHex", "edSig"],
    "committing": ["v", "algSet", "run", "nodeId", "edPub", "mldsaPub", "epoch", "seq", "headHash", "prevAnchorHash", "nextEpochKeyHash"],
    "anchor": ["cstr", "nodeEdSig", "nodeMldsaSig", "witnessSigs"],
    "witnessSig": ["id", "sigB64"],
    "pins": ["v", "run", "nodeId", "nodeEdPub", "trustRootPub", "agentPubs", "epochPubs", "minEpoch", "witnessPubs", "k", "knownHead"],
    "knownHead": ["seq", "headHash"],
    "grantBody": ["grantJson", "issuerSig"],
    "grant": ["v", "run", "nodeId", "capId", "parentCapId", "issuer", "toAgent", "resource", "scopes"],
    "revokeBody": ["revokeJson", "revokerSig"],
    "revoke": ["v", "run", "nodeId", "capId", "revoker"],
    "authz": ["v", "run", "nodeId", "capId", "resource", "scope", "caller", "nonce", "headSeq", "headHash"],
}
LEN = {"edPub": 32, "edSig": 64, "mldsaPub": 1952, "mldsaSig": 3309}
ALG_SET = ["ed25519", "ml-dsa-65"]


def genesis_entry(run, node):
    return f"GENESIS::{run}::{node}"


def genesis_anchor(run, node):
    return f"GENESIS-ANCHOR::{run}::{node}"


def entry_preimage(run, node, prev, seq, typ, body):
    return f"{TAG['entry']}{run}|{node}|{prev}|{seq}|{typ}|{body}"


def anchor_hash(cstr):
    return sha256_hex(utf8(TAG["anchorHash"] + cstr))


def next_epoch_key_hash(pub_b64):
    raw = ub64_strict(pub_b64)
    if raw is None or len(raw) != LEN["mldsaPub"]:
        raise ValueError("bad ML-DSA-65 public key")
    return sha256_hex(utf8(TAG["nextEpochKey"]) + raw)


# ---------------------------------------------------------------- verifiers (classical parts of spec 2)
def verify_pins(pins):
    def bad(w):
        return (False, "pins: " + w)
    if not exact_keys(pins, SCHEMA["pins"]) or type(pins["v"]) is not int or pins["v"] != VERSION:
        return bad("schema/version")
    if not is_id(pins["run"]) or not is_id(pins["nodeId"]):
        return bad("bad run/nodeId")
    if not is_ed_pub(pins["nodeEdPub"]):
        return bad("bad nodeEdPub")
    if not is_ed_pub(pins["trustRootPub"]):
        return bad("bad trustRootPub")
    ap = pins["agentPubs"]
    if not isinstance(ap, dict):
        return bad("bad agentPubs")
    if not all(is_id(a) and a != TRUST_ROOT and is_ed_pub(ap[a]) for a in ap):
        return bad("bad agentPubs")
    avals = list(ap.values())
    if len(set(avals)) != len(avals) or pins["trustRootPub"] in avals:
        return bad("agent keys must be distinct and differ from the trust root")
    ep = pins["epochPubs"]
    if not isinstance(ep, dict):
        return bad("bad epochPubs")
    eks = list(ep.keys())
    if len(eks) < 1 or not all(e == str(i + 1) and is_b64_len(ep[e], LEN["mldsaPub"]) for i, e in enumerate(eks)):
        return bad('epochPubs keys must be exactly "1".."N" with 1952-byte keys')
    if len(set(ep[e] for e in eks)) != len(eks):
        return bad("duplicate epoch keys")
    if not is_int(pins["minEpoch"]):
        return bad("bad minEpoch")
    wp = pins["witnessPubs"]
    if not isinstance(wp, dict):
        return bad("bad witnessPubs")
    wids = list(wp.keys())
    if len(wids) < 1 or not all(is_id(w) and is_b64_len(wp[w], LEN["mldsaPub"]) for w in wids):
        return bad("bad witness ids/keys")
    wvals = [wp[w] for w in wids]
    if len(set(wvals)) != len(wids):
        return bad("duplicate witness keys")
    if any(w in ep.values() for w in wvals):
        return bad("witness key equals an epoch key")
    k = pins["k"]
    if not is_int(k) or k > len(wids):
        return bad("bad k")
    if not (2 * k > len(wids)):
        return bad(f"quorum intersection violated (2k={2 * k} <= n={len(wids)})")
    kh = pins["knownHead"]
    if kh is not None and not (exact_keys(kh, SCHEMA["knownHead"]) and is_int(kh["seq"]) and is_hex64(kh["headHash"])):
        return bad("bad knownHead")
    return (True, None)


def verify_entry_slice(entries, run, node, ed_pub, prev, start):
    seq = start
    for e in entries:
        if not exact_keys(e, SCHEMA["entry"]):
            return {"ok": False, "why": f"entry @{seq} schema"}
        if type(e["v"]) is not int or e["v"] != VERSION:
            return {"ok": False, "why": f"entry @{seq} bad version"}
        if not (type(e["seq"]) is int and e["seq"] == seq):
            return {"ok": False, "why": f"entry seq {describe(e['seq'])} expected {seq}"}
        if e["run"] != run or e["node"] != node:
            return {"ok": False, "why": f"entry @{seq} run/node mismatch"}
        if e["type"] not in TYPES:
            return {"ok": False, "why": f"entry @{seq} bad type"}
        if e["prevHash"] != prev:
            return {"ok": False, "why": f"chain break @{seq} (prevHash)"}
        if parse_canonical(e["bodyJson"]) is None:
            return {"ok": False, "why": f"entry @{seq} bodyJson not canonical JSON object"}
        if not is_hex64(e["hashHex"]) or sha256_hex(utf8(entry_preimage(run, node, prev, seq, e["type"], e["bodyJson"]))) != e["hashHex"]:
            return {"ok": False, "why": f"chain break @{seq} (hash)"}
        if not ed_verify(ed_pub, utf8(TAG["entrySig"] + e["hashHex"]), e["edSig"]):
            return {"ok": False, "why": f"ed sig bad @{seq}"}
        prev = e["hashHex"]
        seq += 1
    return {"ok": True, "head": prev, "nextSeq": seq}


def validate_committing(cstr):
    c = parse_canonical(cstr, SCHEMA["committing"]) if isinstance(cstr, str) else None
    if c is None:
        return None, "committing not canonical / schema"
    if type(c["v"]) is not int or c["v"] != VERSION:
        return None, "bad version"
    if c["algSet"] != ALG_SET:
        return None, "algset downgrade"
    if not is_id(c["run"]) or not is_id(c["nodeId"]):
        return None, "bad run/nodeId"
    if not is_ed_pub(c["edPub"]):
        return None, "bad edPub"
    if not is_b64_len(c["mldsaPub"], LEN["mldsaPub"]):
        return None, "bad mldsaPub"
    if not is_int(c["epoch"]) or not is_int(c["seq"]):
        return None, "epoch/seq not strict ints"
    if not is_hex64(c["headHash"]):
        return None, "bad headHash"
    if not (is_hex64(c["prevAnchorHash"]) or c["prevAnchorHash"] == genesis_anchor(c["run"], c["nodeId"])):
        return None, "bad prevAnchorHash"
    if not (c["nextEpochKeyHash"] is None or is_hex64(c["nextEpochKeyHash"])):
        return None, "bad nextEpochKeyHash"
    return c, None


def step_epoch(state, c, pinned):
    used = list(state["seen"])

    def commits_to_used(keys):
        return c["nextEpochKeyHash"] is not None and any(next_epoch_key_hash(k) == c["nextEpochKeyHash"] for k in keys)
    if c["epoch"] == state["epoch"]:
        if state["pending"] is not None:
            return None, f"epoch {state['epoch']} is closed by a rotation commitment; expected epoch {state['epoch'] + 1}"
        if c["mldsaPub"] != state["key"]:
            return None, "epoch key mismatch"
        if commits_to_used(used):
            return None, "rotation commitment to a key this log already used"
        return {"key": state["key"], "next": {**state, "pending": c["nextEpochKeyHash"]}}, None
    if c["epoch"] == state["epoch"] + 1:
        if state["pending"] is None:
            return None, f"epoch {c['epoch']} started without a rotation commitment"
        if next_epoch_key_hash(c["mldsaPub"]) != state["pending"]:
            return None, f"epoch {c['epoch']} key does not match the rotation commitment"
        if pinned and pinned != c["mldsaPub"]:
            return None, f"epoch {c['epoch']} key does not match pin"
        if c["mldsaPub"] in used:
            return None, f"epoch {c['epoch']} key reuse"
        if commits_to_used(used + [c["mldsaPub"]]):
            return None, "rotation commitment to a key this log already used"
        return {"key": c["mldsaPub"], "next": {"epoch": c["epoch"], "key": c["mldsaPub"], "pending": c["nextEpochKeyHash"], "seen": set(state["seen"]) | {c["mldsaPub"]}}}, None
    return None, f"epoch {c['epoch']} after epoch {state['epoch']} (skipped or decreased)"


def verify_log_classical(entries, anchors, pins):
    """Spec 2.4 without ML-DSA: returns ("fail", why) or ("ok", result, unchecked) where `unchecked`
    lists the post-quantum checks this verifier could not perform."""
    ok, why = verify_pins(pins)
    if not ok:
        return ("fail", why)
    if not isinstance(entries, list) or len(entries) < 1:
        return ("fail", "no entries")
    if not isinstance(anchors, list) or len(anchors) < 1:
        return ("fail", "no anchors")
    r = verify_entry_slice(entries, pins["run"], pins["nodeId"], pins["nodeEdPub"], genesis_entry(pins["run"], pins["nodeId"]), 1)
    if not r["ok"]:
        return ("fail", r["why"])
    state = {"epoch": 1, "key": pins["epochPubs"]["1"], "pending": None, "seen": {pins["epochPubs"]["1"]}}
    prev_anchor = genesis_anchor(pins["run"], pins["nodeId"])
    prev_seq = 0
    unchecked = []
    for a in anchors:
        if not exact_keys(a, SCHEMA["anchor"]):
            return ("fail", "anchor bad: anchor schema")
        c, why = validate_committing(a["cstr"])
        if why:
            return ("fail", "anchor bad: " + why)
        # binding before the epoch step (section 2.4 step 4): a foreign anchor is refused as foreign, not by its epoch
        if c["run"] != pins["run"] or c["nodeId"] != pins["nodeId"]:
            return ("fail", "anchor bad: anchor run/nodeId mismatch")
        pinned = pins["epochPubs"].get(str(c["epoch"]))
        step, why = step_epoch(state, c, pinned)
        if why:
            return ("fail", "anchor bad: " + why)
        if c["edPub"] != pins["nodeEdPub"]:
            return ("fail", "anchor bad: node key mismatch")
        if c["mldsaPub"] != step["key"]:
            return ("fail", "anchor bad: epoch key mismatch")
        if c["prevAnchorHash"] != prev_anchor:
            return ("fail", "anchor bad: anchor chain break")
        if not ed_verify(pins["nodeEdPub"], utf8(TAG["anchorEd"] + a["cstr"]), a["nodeEdSig"]):
            return ("fail", "anchor bad: ed sig bad")
        unchecked.append(f"anchor @{c['seq']}: node ML-DSA-65 signature")
        if not isinstance(a["witnessSigs"], list):
            return ("fail", "anchor bad: witnessSigs not an array")
        n = len(pins["witnessPubs"])
        if len(a["witnessSigs"]) > n:
            return ("fail", f"anchor bad: too many witness signatures ({len(a['witnessSigs'])} > {n})")
        unchecked.append(f"anchor @{c['seq']}: witness ML-DSA-65 signatures / quorum {pins['k']}")
        if not c["seq"] > prev_seq:
            return ("fail", "anchor seq not rising")
        if c["seq"] > len(entries) or entries[c["seq"] - 1]["hashHex"] != c["headHash"]:
            return ("fail", f"anchor not bound to entry @{c['seq']}")
        state = step["next"]
        prev_seq = c["seq"]
        prev_anchor = anchor_hash(a["cstr"])
    if state["epoch"] < pins["minEpoch"]:
        return ("fail", f"stale: last anchor is epoch {state['epoch']}, verifier requires at least epoch {pins['minEpoch']}")
    if prev_seq != len(entries):
        return ("fail", f"tail not PQ-anchored: {len(entries) - prev_seq} past last anchor")
    kh = pins["knownHead"]
    if kh is not None:
        if len(entries) < kh["seq"]:
            return ("fail", f"rollback: {len(entries)} entries, verifier has seen {kh['seq']}")
        if entries[kh["seq"] - 1]["hashHex"] != kh["headHash"]:
            return ("fail", f"fork: entry @{kh['seq']} differs from the head the verifier has seen")
    return ("ok", {"head": {"seq": len(entries), "headHash": r["head"]}, "epoch": state["epoch"], "pendingRotation": state["pending"] is not None, "lastAnchorHash": prev_anchor}, unchecked)


PQ_ONLY = re.compile(r"mldsa sig bad|witness quorum")

# ---------------------------------------------------------------- authority (spec 4, complete)


def grant_problem(g):
    if type(g.get("v")) is not int or g["v"] != VERSION:
        return "bad version"
    if not is_id(g["run"]) or not is_id(g["nodeId"]) or not is_id(g["capId"]):
        return "bad ids"
    if not (g["parentCapId"] is None or is_id(g["parentCapId"])):
        return "bad parentCapId"
    if not (g["issuer"] == TRUST_ROOT or is_id(g["issuer"])):
        return "bad issuer"
    if not is_id(g["toAgent"]) or g["toAgent"] == TRUST_ROOT:
        return "bad toAgent"
    sc = g["scopes"]
    if not isinstance(sc, list) or len(sc) < 1 or len(sc) > 32 or not all(is_id(s) for s in sc) or len(set(sc)) != len(sc):
        return "bad scopes"
    if not is_resource(g["resource"], allow_wildcard=g["parentCapId"] is None):
        return "bad resource"
    return None


class Authorizer:
    def __init__(self, entries, pins, replay_cache=None):
        self.pins = pins
        self.ok, self.pins_why = verify_pins(pins)
        self.warnings = []
        self.voided = {}
        self.grants = {}
        self.revoked = set()
        self.replay = replay_cache
        self.list = list(entries) if isinstance(entries, list) else []
        if not self.ok:
            return
        candidates = []
        signed_count = {}

        def seq_of(e):
            return e["seq"] if isinstance(e, dict) and is_int(e.get("seq")) else "?"

        def principal_key(pid):
            if pid == TRUST_ROOT:
                return pins["trustRootPub"]
            return pins["agentPubs"][pid] if pid in pins["agentPubs"] else None
        for e in self.list:  # pass 1
            if not isinstance(e, dict) or e.get("type") != "GRANT":
                continue
            body = parse_canonical(e.get("bodyJson"), SCHEMA["grantBody"])
            g = parse_canonical(body["grantJson"], SCHEMA["grant"]) if body else None
            if not body:
                why = "body is not {grantJson, issuerSig}"
            elif not g:
                why = "grantJson not canonical / schema"
            else:
                why = grant_problem(g)
                if why is None and (g["run"] != pins["run"] or g["nodeId"] != pins["nodeId"]):
                    why = "bound to another log"
                if why is None and not ed_verify(principal_key(g["issuer"]), utf8(TAG["grant"] + body["grantJson"]), body["issuerSig"]):
                    why = "issuer signature invalid"
            if why:
                self.warnings.append(f"GRANT @{seq_of(e)} ignored: {why}")
                continue
            candidates.append({**g, "seq": e["seq"]})
            signed_count[g["capId"]] = signed_count.get(g["capId"], 0) + 1

        def depth_of(g):
            d = 0
            guard = set()
            while g is not None and g["parentCapId"] is not None and g["capId"] not in guard:
                guard.add(g["capId"])
                g = self.grants.get(g["parentCapId"])
                d += 1
            return d

        def chain_problem(g):
            if signed_count.get(g["capId"], 0) > 1:
                return "duplicate capId"
            if g["parentCapId"] is None:
                return None if g["issuer"] == TRUST_ROOT else "root grant not issued by trust-root"
            if g["issuer"] == TRUST_ROOT:
                return "non-root grant issued by trust-root"
            parent = self.grants.get(g["parentCapId"])
            if parent is None:
                return "parent void" if g["parentCapId"] in self.voided else "parent missing or later in log"
            if not parent["seq"] < g["seq"]:
                return "parent not earlier"
            if g["issuer"] != parent["toAgent"]:
                return "issuer is not the parent holder"
            if not all(s in parent["scopes"] for s in g["scopes"]):
                return "scope escalation"
            if not covers(g["resource"], parent["resource"]):
                return "resource escalation"
            if depth_of(parent) + 1 > 32:
                return "delegation too deep"
            return None
        for g in candidates:  # pass 2
            why = chain_problem(g)
            if why:
                self.voided[g["capId"]] = why
                self.warnings.append(f"GRANT {g['capId']} @{g['seq']} void: {why}")
                continue
            self.grants[g["capId"]] = g
        by_id = {g["capId"]: g for g in candidates}

        def authorized_revokers(cap_id):
            out = {TRUST_ROOT}
            g = by_id.get(cap_id)
            guard = set()
            if g:
                out.add(g["toAgent"])
            while g is not None and g["capId"] not in guard:
                guard.add(g["capId"])
                out.add(g["issuer"])
                g = None if g["parentCapId"] is None else by_id.get(g["parentCapId"])
            return out
        for e in self.list:  # REVOKEs
            if not isinstance(e, dict) or e.get("type") != "REVOKE":
                continue
            body = parse_canonical(e.get("bodyJson"), SCHEMA["revokeBody"])
            rv = parse_canonical(body["revokeJson"], SCHEMA["revoke"]) if body else None
            if not rv or type(rv["v"]) is not int or rv["v"] != VERSION or not is_id(rv["capId"]) or not (rv["revoker"] == TRUST_ROOT or is_id(rv["revoker"])) or not is_id(rv["run"]) or not is_id(rv["nodeId"]):
                self.warnings.append(f"REVOKE @{seq_of(e)} ignored: malformed")
                continue
            if rv["run"] != pins["run"] or rv["nodeId"] != pins["nodeId"]:
                self.warnings.append(f"REVOKE @{seq_of(e)} ignored: bound to another log")
                continue
            self.revoked.add(rv["capId"])
            key = principal_key(rv["revoker"])
            sig_ok = key is not None and ed_verify(key, utf8(TAG["revoke"] + body["revokeJson"]), body["revokerSig"])
            if not (sig_ok and rv["revoker"] in authorized_revokers(rv["capId"])):
                self.warnings.append(f"REVOKE {rv['capId']} @{seq_of(e)} unattributed" + (" (revoker is not the trust root, an issuer in the chain, or the holder)" if sig_ok else " (bad or missing revoker signature)"))

    def ancestors(self, cap_id):
        out = []
        g = self.grants.get(cap_id)
        guard = set()
        while g is not None and g["capId"] not in guard:
            guard.add(g["capId"])
            out.append(g)
            g = None if g["parentCapId"] is None else self.grants.get(g["parentCapId"])
        return out

    def authorize(self, cap_id, resource, scope, caller):
        def deny(why):
            return {"allow": False, "why": why}
        if not self.ok:
            return deny(self.pins_why)
        if not is_id(cap_id):
            return deny("bad capId")
        if not is_resource(resource):
            return deny("bad resource")
        if not is_id(scope) or not is_id(caller) or caller == TRUST_ROOT:
            return deny("bad scope/caller")
        if cap_id in self.voided:
            return deny(f"void grant: {self.voided[cap_id]}")
        rec = self.grants.get(cap_id)
        if rec is None:
            return deny("no such capability")
        if rec["toAgent"] != caller:
            return deny("caller is not the holder")
        chain = self.ancestors(cap_id)
        for g in chain:
            if g["capId"] in self.revoked:
                return deny(f"revoked: {g['capId']}")
        if chain[-1]["parentCapId"] is not None:
            return deny("broken chain")
        if scope not in rec["scopes"] or not covers(resource, rec["resource"]):
            return deny("out of scope")
        return {"allow": True, "why": "ok", "chain": [g["capId"] for g in chain]}

    def authorize_signed(self, request_json, sig_b64):
        def deny(why):
            return {"allow": False, "why": why}
        if not self.ok:
            return deny(self.pins_why)
        if self.replay is None:
            return deny("no replay cache configured")
        q = parse_canonical(request_json, SCHEMA["authz"])
        if q is None or type(q["v"]) is not int or q["v"] != VERSION:
            return deny("bad request")
        if q["run"] != self.pins["run"] or q["nodeId"] != self.pins["nodeId"]:
            return deny("request bound to another log")
        if not is_id(q["caller"]) or q["caller"] not in self.pins["agentPubs"]:
            return deny("unknown caller")
        nonce = ub64_strict(q["nonce"])
        if nonce is None or len(nonce) < 16:
            return deny("bad nonce")
        hs = q["headSeq"]
        if not is_int(hs) or hs > len(self.list) or not is_hex64(q["headHash"]) or self.list[hs - 1].get("hashHex") != q["headHash"]:
            return deny("request head is not a prefix of this log")
        if not ed_verify(self.pins["agentPubs"][q["caller"]], utf8(TAG["authz"] + request_json), sig_b64):
            return deny("request signature invalid")
        rk = f"{q['caller']}|{q['nonce']}"
        if rk in self.replay:
            return deny("replayed request")
        self.replay.add(rk)
        return self.authorize(q["capId"], q["resource"], q["scope"], q["caller"])


# ---------------------------------------------------------------- seal (spec 5), classical stages
SEAL_HEADER = {"v": 2, "kem": "ml-kem-768+x25519", "aead": "aes-256-gcm"}
SEAL_HEADER_JCS = '{"aead":"aes-256-gcm","kem":"ml-kem-768+x25519","v":2}'
SEAL_TAG = "PCMC/v2/seal|"
SEAL_SALT = b"PCMC/v2/seal-salt|"
SENDER_TAG = "PCMC/v2/seal-sender|"
ENV_KEYS = ["v", "kem", "aead", "ct", "epk", "iv", "tag", "data"]
SIGNED_KEYS = ["senderId", "senderSig"]
AEAD_FAIL = "Unsupported state or unable to authenticate data"  # the reference's (Node) message; mapped from cryptography's InvalidTag


def seal_context(aad_bytes, sender_id=""):
    return utf8(SEAL_TAG + SEAL_HEADER_JCS + "|" + sender_id + "|") + aad_bytes


def x25519(priv_raw, peer_raw):
    return X25519PrivateKey.from_private_bytes(priv_raw).exchange(X25519PublicKey.from_public_bytes(peer_raw))


def x25519_pub(priv_raw):
    return X25519PrivateKey.from_private_bytes(priv_raw).public_key().public_bytes(RAW, RAWPUB)


def hkdf32(ikm, salt, info):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)


def derive_seal_key(ssM, ssX, ctM, epk, x_pub, mlkem_pub, context):
    return hkdf32(ssM + ssX + ctM + epk + x_pub + mlkem_pub, SEAL_SALT, context)


def py_open(env, aad, expected_sender, ssm_lookup, x_priv_raw, x_pub_raw, mlkem_pub_raw):
    """Spec 5.2 with the reference's refusal strings. ssm_lookup(ct_b64) -> ssM bytes or None (needs ML-KEM)."""
    if not isinstance(aad, (str, bytes)):
        raise TypeError('aad (string or bytes) is required; pass "" explicitly for none')
    if isinstance(aad, str):
        try:
            aad_b = aad.encode("utf-8")
        except UnicodeEncodeError:
            raise TypeError("aad must be well-formed Unicode (no lone surrogates)")
    else:
        aad_b = aad
    signed = isinstance(env, dict) and "senderId" in env
    if not exact_keys(env, ENV_KEYS + (SIGNED_KEYS if signed else [])):
        raise ValueError("malformed envelope")
    for k, v in SEAL_HEADER.items():
        if env.get(k) != v or type(env.get(k)) is not type(v):
            raise ValueError(f"unsupported header field {k}")
    ct, epk, iv, tag = (ub64_strict(env[k]) for k in ("ct", "epk", "iv", "tag"))
    data = b"" if env["data"] == "" else ub64_strict(env["data"])
    if ct is None or len(ct) != 1088 or epk is None or len(epk) != 32 or iv is None or len(iv) != 12 or tag is None or len(tag) != 16 or data is None:
        raise ValueError("malformed envelope")
    if signed and not expected_sender:
        raise ValueError("sender-signed envelope: expectedSender is required")
    if expected_sender:
        if not signed:
            raise ValueError("expected a sender-signed envelope")
        if not is_id(env["senderId"]) or env["senderId"] == "trust-root" or env["senderId"] != expected_sender["id"]:  # trust-root is reserved (section 1.3)
            raise ValueError("sender mismatch")
        rest = {k: v for k, v in env.items() if k != "senderSig"}
        if not ed_verify(expected_sender["pubB64"], utf8(SENDER_TAG + jcs(rest)), env["senderSig"]):
            raise ValueError("sender signature invalid")
    context = seal_context(aad_b, env["senderId"] if signed else "")
    ssM = ssm_lookup(env["ct"])
    if ssM is None:
        raise NeedsPQ("ML-KEM-768 decapsulation")
    try:
        ssX = x25519(x_priv_raw, epk)
    except Exception:  # cryptography refuses low-order / invalid peers before any secret exists; section 5.1
        raise ValueError("x25519: degenerate shared secret")  # step 2 names ONE message for that refusal
    if len(ssX) != 32 or ssX == bytes(32):
        raise ValueError("x25519: degenerate shared secret")
    key = derive_seal_key(ssM, ssX, ct, epk, x_pub_raw, mlkem_pub_raw, context)
    try:
        return AESGCM(key).decrypt(iv, data + tag, context)
    except InvalidTag:
        raise ValueError(AEAD_FAIL)


# ---------------------------------------------------------------- vector files
def main(vdir):
    def text(name):
        with open(os.path.join(vdir, name), "r", encoding="utf-8", newline="") as f:
            return f.read()

    def load(name):
        return strict_parse(text(name))

    def unhex(h):
        return bytes.fromhex(h)

    def sec_jcs():
        for it in load("jcs.json")["items"]:
            name = f"jcs {it['name']}"
            try:
                parsed = strict_parse(it["inputText"])
                parse_ok, perr = True, ""
            except StrictJSONError as e:
                parsed, parse_ok, perr = None, False, str(e)
            if it["jcs"] is not None:
                if not parse_ok:
                    check(name, False, "strict parse refused an accepted text: " + perr)
                    continue
                try:
                    got = jcs(parsed)
                except (ValueError, TypeError) as e:
                    check(name, False, "jcs raised: " + str(e))
                    continue
                pc = isinstance(parsed, dict) and got == it["inputText"]
                check(name, got == it["jcs"] and pc == it["parseCanonicalAccepts"], f"got {got!r} (parseCanonical={pc}) expected {it['jcs']!r} ({it['parseCanonicalAccepts']})")
            else:
                check(name, parse_canonical(it["inputText"]) is None, "ACCEPTED a reject case")

    def sec_b64():
        for it in load("b64.json")["items"]:
            u = ub64_strict(it["input"])
            name = f"b64 {json.dumps(it['input'])[:50]}"
            if it["accept"]:
                check(name, u is not None and u.hex() == it["decodedHex"], "rejected" if u is None else u.hex())
            else:
                check(name, u is None, "accepted")

    def sec_ids():
        I = load("ids.json")
        for it in I["ids"]:
            check(f"isId {json.dumps(it['value'])[:40]}", is_id(it["value"]) == it["isId"])
        for it in I["agentIds"]["items"]:
            check(f"agentId {json.dumps(it['value'])[:40]}", (is_id(it["value"]) and it["value"] != TRUST_ROOT) == it["validAgentId"])
        for it in I["resources"]:
            check(f"resource {json.dumps(it['value'])[:40]}", is_resource(it["value"]) == it["query"] and is_resource(it["value"], True) == it["rootGrant"])
        for it in I["covers"]:
            check(f"covers({it['child']}, {it['parent']})", covers(it["child"], it["parent"]) == it["covers"])

    def sec_keys():
        K = load("keys.json")
        for k in K["ed25519"]:
            pub = ed_pub_from_seed(unhex(k["seedHex"]))
            check(f"ed25519 {k['name']} public key from seed", pub.hex() == k["pubHex"] and b64(pub) == k["pubB64"] and len(pub) == k["pubLen"])
            if "signatureOfEmptyMessageHex" in k:
                check(f"ed25519 {k['name']} RFC 8032 signature of the empty message", ed_sign(unhex(k["seedHex"]), b"").hex() == k["signatureOfEmptyMessageHex"])
        for k in K["mldsa65"]:
            raw = ub64_strict(k["pubB64"])
            check(f"ml-dsa-65 {k['name']} encoding consistency (length 1952, hex, sha256)", raw is not None and len(raw) == k["pubLen"] == 1952 and raw.hex() == k["pubHex"] and sha256_hex(raw) == k["pubSha256"])
            skip(f"ml-dsa-65 {k['name']} key derivation from seed", "no FIPS 204 library")
        R = K["sealRecipient"]
        raw = ub64_strict(R["pubB64"])
        check("seal recipient X25519 public key from the private scalar", x25519_pub(unhex(R["xPrivHex"])).hex() == R["xPubHex"])
        check("seal recipient encoding (1184 + 32 bytes, pubB64 = mlkemPub || xPub)", raw is not None and len(raw) == 1216 and raw[:1184].hex() == R["mlkemPubHex"] and raw[1184:].hex() == R["xPubHex"])
        skip("seal recipient ML-KEM-768 public key from seed d||z", "no FIPS 203 library")
        for it in K["edPubValidity"]["items"]:
            check(f"isEdPub {it['name']}", is_ed_pub(it["pubB64"]) == it["isEdPub"], f"own decoder says {is_ed_pub(it['pubB64'])}")

    def sec_entry_hash():
        for it in load("entry-hash.json")["items"]:
            pre = entry_preimage(it["run"], it["node"], it["prevHash"], it["seq"], it["type"], it["bodyJson"])
            seed = unhex(it["nodeEdSeedHex"])
            check(f"entry {it['name']} preimage", pre == it["preimage"] and utf8(pre).hex() == it["preimageUtf8Hex"])
            check(f"entry {it['name']} sha256", sha256_hex(utf8(pre)) == it["hashHex"])
            check(f"entry {it['name']} signature verifies", it["edSigMessage"] == TAG["entrySig"] + it["hashHex"] and ed_verify(it["nodeEdPubB64"], utf8(it["edSigMessage"]), it["edSig"]))
            check(f"entry {it['name']} signature reproduced from the seed", b64(ed_pub_from_seed(seed)) == it["nodeEdPubB64"] and b64(ed_sign(seed, utf8(it["edSigMessage"]))) == it["edSig"])
            check(f"entry {it['name']} bodyJson canonical (own JCS)", parse_canonical(it["bodyJson"]) is not None)

    def sec_anchor_hash():
        A = load("anchor-hash.json")
        prev = A["genesisAnchor"]
        for a in A["anchors"]:
            c, why = validate_committing(a["cstr"])
            check(f"anchor {a['name']} committing valid (own parser)", c is not None, why or "")
            check(f"anchor {a['name']} anchorHash", anchor_hash(a["cstr"]) == a["anchorHash"])
            check(f"anchor {a['name']} chains from the previous anchor", a["prevAnchorHashInCstr"] == prev and c is not None and c["prevAnchorHash"] == prev)
            prev = a["anchorHash"]
        for c in A["commitments"]:
            check(f"commitment {c['nextEpochKeyHash'][:12]}", next_epoch_key_hash(c["mldsaPubB64"]) == c["nextEpochKeyHash"] and sha256_hex(ub64_strict(c["mldsaPubB64"])) == c["mldsaPubSha256"])

    LOG = {}

    def sec_log():
        texts = {"pins": text("log-vector-1/pins.json"), "entries": text("log-vector-1/entries.json"), "anchors": text("log-vector-1/anchors.json")}
        P, E, AN = strict_parse(texts["pins"]), strict_parse(texts["entries"]), strict_parse(texts["anchors"])
        LOG["P"], LOG["E"] = P, E
        M = load("log-vector-1/mutations.json")
        for node in ("n1", "n2"):
            res = verify_log_classical(E[node], AN[node], P[node])
            base = M["baseline"] if node == "n1" else M["baseline"]["n2"]
            if res[0] == "ok":
                r = res[1]
                check(f"{node} verifies (classical rules only) with the published head/epoch/lastAnchorHash", r["head"] == base["head"] and r["epoch"] == base["epoch"] and r["pendingRotation"] == base["pendingRotation"] and r["lastAnchorHash"] == base["lastAnchorHash"], json.dumps(r))
                skip(f"{node} post-quantum checks", "; ".join(res[2]))
            else:
                check(f"{node} verifies", False, res[1])

        def parse_path(path):
            toks, consumed = [], 0
            for m in re.finditer(r"\[(\d+)\]|\.([^.\[]+)", path):
                if m.start() != consumed:
                    raise ValueError("path syntax: " + path)
                consumed = m.end()
                toks.append(int(m.group(1)) if m.group(1) is not None else m.group(2))
            if consumed != len(path):
                raise ValueError("path syntax: " + path)
            return toks

        def apply_ops(ops):
            t = dict(texts)
            for op in ops:
                if op["op"] == "fileText":
                    n = t[op["file"]].count(op["find"])
                    if n != op["occurrencesInFile"]:
                        raise ValueError(f"fileText: {n} occurrences of {op['find']!r}, vector says {op['occurrencesInFile']}")
                    s, idx = t[op["file"]], -1
                    for _ in range(op["occurrence"]):
                        idx = s.index(op["find"], idx + 1)
                    t[op["file"]] = s[:idx] + op["replace"] + s[idx + len(op["find"]):]
            v = {"entries": strict_parse(t["entries"])["n1"], "anchors": strict_parse(t["anchors"])["n1"], "pins": strict_parse(t["pins"])["n1"]}
            for op in ops:
                if op["op"] == "fileText":
                    continue
                if op["op"] == "truncate":
                    del v[op["target"]][op["length"]:]
                    continue
                toks = parse_path(op["path"])
                if not toks:
                    if op["op"] != "set":
                        raise ValueError("root path needs set")
                    v[op["target"]] = json.loads(json.dumps(op["value"]))
                    continue
                cur = v[op["target"]]
                for k in toks[:-1]:
                    cur = cur[k]
                last = toks[-1]
                if op["op"] == "set":
                    cur[last] = json.loads(json.dumps(op["value"]))
                elif op["op"] == "delete":
                    del cur[last]
                elif op["op"] == "insert":
                    cur.insert(last, json.loads(json.dumps(op["value"])))
                elif op["op"] == "replaceText":
                    if not isinstance(cur[last], str) or op["find"] not in cur[last]:
                        raise ValueError("replaceText target")
                    cur[last] = cur[last].replace(op["find"], op["replace"], 1)
                else:
                    raise ValueError("unknown op " + op["op"])
            return v
        for m in M["mutations"]:
            name = f"{m['id']} {m['title']}"
            try:
                v = apply_ops(m["ops"])
            except Exception as e:
                check(name, False, "apply: " + str(e))
                continue
            exp = m["expected"]["strictText"] if m["expected"].get("mayDiffer") else m["expected"]
            tag = "  [MAY differ: strictText branch]" if m["expected"].get("mayDiffer") else ""
            res = verify_log_classical(v["entries"], v["anchors"], v["pins"])
            if exp["ok"]:
                check(name + tag + "  (classical rules only: ML-DSA node signatures, witness-signature elements and quorums are not examined here)", res[0] == "ok", res[1] if res[0] == "fail" else "")
            elif res[0] == "fail":
                check(name + tag, re.search(exp["whyRegex"], res[1]) is not None, f"got {res[1]!r} expected /{exp['whyRegex']}/")
            elif PQ_ONLY.search(exp["whyRegex"]):
                skip(name, "the violated rule is an ML-DSA-65 signature / quorum check (classical rules pass)")
            else:
                check(name + tag, False, f"classical verifier accepted, expected /{exp['whyRegex']}/")

    def sec_grant_sig():
        G = load("grant-sig.json")
        for g in G["grants"]:
            parsed = parse_canonical(g["grantJson"], SCHEMA["grant"])
            seed = unhex(g["issuerSeedHex"])
            check(f"grant {g['name']} canonical fields and body", parsed == g["fields"] and g["preimage"] == TAG["grant"] + g["grantJson"] and g["bodyJson"] == jcs({"grantJson": g["grantJson"], "issuerSig": g["issuerSig"]}))
            check(f"grant {g['name']} issuer signature verifies", ed_verify(g["issuerPubB64"], utf8(g["preimage"]), g["issuerSig"]))
            check(f"grant {g['name']} signature reproduced from the seed", b64(ed_pub_from_seed(seed)) == g["issuerPubB64"] and b64(ed_sign(seed, utf8(g["preimage"]))) == g["issuerSig"])
        for r in G["revokes"]:
            parsed = parse_canonical(r["revokeJson"], SCHEMA["revoke"])
            seed = unhex(r["revokerSeedHex"])
            check(f"revoke {r['name']} canonical fields and body", parsed == r["fields"] and r["preimage"] == TAG["revoke"] + r["revokeJson"] and r["bodyJson"] == jcs({"revokeJson": r["revokeJson"], "revokerSig": r["revokerSig"]}))
            check(f"revoke {r['name']} signature by the recorded signer", b64(ed_pub_from_seed(seed)) == r["revokerPubB64"] and b64(ed_sign(seed, utf8(r["preimage"]))) == r["revokerSig"] and ed_verify(r["revokerPubB64"], utf8(r["preimage"]), r["revokerSig"]))
        for q in G["authzRequests"]:
            seed = unhex(q["callerSeedHex"])
            check(f"authz request {q['name']} signature", q["preimage"] == TAG["authz"] + q["requestJson"] and ed_verify(q["callerPubB64"], utf8(q["preimage"]), q["sigB64"]) and b64(ed_sign(seed, utf8(q["preimage"]))) == q["sigB64"])
        for n in G["negatives"]:
            check(f"grant-sig negative {n['name']}", ed_verify(n["verifyUnderPubB64"], utf8(n["preimage"]), n["issuerSig"]) == n["verifies"])

    def sec_authz():
        Z = load("authz.json")
        n3 = Z["n3"]
        res = verify_log_classical(n3["entries"], n3["anchors"], n3["pins"])
        check("n3 log verifies (classical rules only)", res[0] == "ok" and res[1]["head"] == n3["verifyLog"]["head"], res[1] if res[0] == "fail" else "")
        az = Authorizer(n3["entries"], n3["pins"])
        check("n3 warnings exactly as expected (section 4.4 order)", az.warnings == n3["expectedWarnings"], json.dumps(az.warnings))
        check("n3 live grants", list(az.grants.keys()) == n3["expectedGrants"], json.dumps(list(az.grants.keys())))
        check("n3 voided grants", az.voided == n3["expectedVoided"], json.dumps(az.voided))
        check("n3 revoked set", sorted(az.revoked) == n3["expectedRevokedSorted"], json.dumps(sorted(az.revoked)))
        for t in n3["tuples"]:
            got = az.authorize(t["capId"], t["resource"], t["scope"], t["caller"])
            check(f"n3 authorize({t['capId']}, {t['resource']}, {t['scope']}, {t['caller']})", got == t["expected"], f"got {json.dumps(got)} expected {json.dumps(t['expected'])}")
        az_nc = Authorizer([e for e in n3["entries"] if e["type"] != "CLAIM"], n3["pins"])
        check("n3 CLAIM invariance: warnings identical without CLAIMs", az_nc.warnings == az.warnings)
        check("n3 CLAIM invariance: every tuple identical without CLAIMs", all(az_nc.authorize(t["capId"], t["resource"], t["scope"], t["caller"]) == az.authorize(t["capId"], t["resource"], t["scope"], t["caller"]) for t in n3["tuples"]))
        shared = set()
        az_shared, az_none = Authorizer(n3["entries"], n3["pins"], shared), Authorizer(n3["entries"], n3["pins"], None)
        for s in n3["signedRequests"]["sequence"]:
            a = az_shared if s["replayCache"] == "shared" else az_none if s["replayCache"] == "none" else Authorizer(n3["entries"], n3["pins"], set())
            got = a.authorize_signed(s["requestJson"], s["sigB64"])
            check(f"n3 signed {s['name']} [{s['replayCache']}]", got == s["expected"], f"got {json.dumps(got)} expected {json.dumps(s['expected'])}")
        P, E = LOG.get("P"), LOG.get("E")
        if P is None:
            P, E = load("log-vector-1/pins.json"), load("log-vector-1/entries.json")
        az1 = Authorizer(E["n1"], P["n1"])
        check("log-vector-1 n1 warnings", az1.warnings == Z["logVector1"]["expectedWarnings"], json.dumps(az1.warnings))
        for t in Z["logVector1"]["tuples"]:
            got = az1.authorize(t["capId"], t["resource"], t["scope"], t["caller"])
            check(f"n1 authorize({t['capId']}, {t['resource']}, {t['scope']}, {t['caller']})", got == t["expected"], json.dumps(got))

    def sec_detector():
        D = load("detector.json")
        for c in D["cases"]:
            skip(f"detector {c['name']}", "participation requires verifying ML-DSA-65 node signatures (no FIPS 204 library); only check-vectors.mjs adjudicates this file")

    def sec_seal():
        S = load("seal.json")
        R = S["recipient"]
        x_priv, x_pub, mlkem_pub = unhex(R["xPrivHex"]), unhex(R["xPubHex"]), unhex(R["mlkemPubHex"])
        ssm_by_ct = {}
        for v in S["vectors"] + S["decryptOnly"]:
            ssm_by_ct[v["envelope"]["ct"]] = unhex(v.get("ssMHex") or v.get("ssMHexForVerifiersWithoutMlKem"))
        for v in S["vectors"]:
            env, aad = v["envelope"], unhex(v["aadHex"])
            ctx = seal_context(aad, v["senderId"])
            check(f"seal {v['name']} context bytes", ctx.hex() == v["contextHex"])
            eph = unhex(v["ephemeralXPrivHex"])
            epk = x25519_pub(eph)
            check(f"seal {v['name']} X25519 ephemeral public key", epk.hex() == v["epkHex"] and b64(epk) == env["epk"])
            ssX = x25519(eph, x_pub)
            check(f"seal {v['name']} X25519 shared secret", ssX.hex() == v["ssXHex"])
            skip(f"seal {v['name']} ML-KEM-768 encapsulation (kemSeedHex -> ct, ssM)", "no FIPS 203 library; ssMHex is taken from the vector")
            ssM, ct = unhex(v["ssMHex"]), ub64_strict(env["ct"])
            ikm = ssM + ssX + ct + epk + x_pub + mlkem_pub
            key = hkdf32(ikm, SEAL_SALT, ctx)
            check(f"seal {v['name']} HKDF-SHA-256 key", ikm.hex() == v["ikmHex"] and key.hex() == v["keyHex"] and SEAL_SALT.hex() == v["saltHex"])
            iv, tag = ub64_strict(env["iv"]), ub64_strict(env["tag"])
            data = b"" if env["data"] == "" else ub64_strict(env["data"])
            pt = unhex(v["plaintextHex"])
            try:
                dec = AESGCM(key).decrypt(iv, data + tag, ctx)
                check(f"seal {v['name']} AES-256-GCM decrypt -> plaintext", dec == pt, dec.hex())
            except InvalidTag:
                check(f"seal {v['name']} AES-256-GCM decrypt -> plaintext", False, "InvalidTag")
            check(f"seal {v['name']} AES-256-GCM encrypt reproduces data||tag", AESGCM(key).encrypt(iv, pt, ctx) == data + tag)
            if v["senderId"]:
                rest = {k: val for k, val in env.items() if k != "senderSig"}
                check(f"seal {v['name']} sender signature (own JCS of the envelope)", v["senderSigMessage"] == SENDER_TAG + jcs(rest) and ed_verify(v["senderPubB64"], utf8(v["senderSigMessage"]), env["senderSig"]))
        for d in S["decryptOnly"]:
            try:
                pt = py_open(d["envelope"], unhex(d["aadHex"]), d["expectedSender"], ssm_by_ct.get, x_priv, x_pub, mlkem_pub)
                check(f"seal decrypt-only {d['name']} (ssM from the vector, not decapsulated)", pt.hex() == d["expectedPlaintextHex"], pt.hex())
            except NeedsPQ as e:
                skip(f"seal decrypt-only {d['name']}", str(e))
            except Exception as e:
                check(f"seal decrypt-only {d['name']}", False, str(e))
        for n in S["negatives"]:
            name = f"seal negative {n['name']}"
            if n.get("recipient"):
                skip(name, "needs ML-KEM-768 decapsulation under the second recipient's key")
                continue
            aad = unhex(n["aadHex"]) if "aadHex" in n else n["aadInvalidValue"]
            try:
                got = py_open(n["envelope"], aad, n["expectedSender"], ssm_by_ct.get, x_priv, x_pub, mlkem_pub)
                check(name, False, f"returned plaintext {got.hex()}")
            except NeedsPQ as e:
                skip(name, f"{e} (the ciphertext is not one whose ssM the vector publishes)")
            except Exception as e:
                check(name, re.search(n["errorRegex"], str(e)) is not None, f"raised {str(e)!r}, expected /{n['errorRegex']}/")
        # In-code negatives (2026-12-13 erratum): a JSON vector cannot carry a lone surrogate (strict_parse refuses
        # it), so the string is built here. Spec 5.2: refused with the reference's TypeError and message.
        d0 = S["decryptOnly"][0]
        for label, bad in (("high", "a\ud800b"), ("low", "\udc00")):
            name = f"seal in-code negative lone-{label}-surrogate aad"
            try:
                py_open(d0["envelope"], bad, d0["expectedSender"], ssm_by_ct.get, x_priv, x_pub, mlkem_pub)
                check(name, False, "returned plaintext")
            except Exception as e:
                check(name, type(e) is TypeError and str(e) == "aad must be well-formed Unicode (no lone surrogates)", f"{type(e).__name__}: {e}")

    def sec_digests():
        rows = re.findall(r"^\| `([^`]+)` \| `([0-9a-f]{64})` \| (\d+) \|$", text("VECTORS.md"), flags=re.M)
        check("VECTORS.md lists digests", len(rows) >= 14, str(len(rows)))
        for name, digest, nbytes in rows:
            raw = text(name).encode("utf-8")
            check(f"digest {name}", hashlib.sha256(raw).hexdigest() == digest and len(raw) == int(nbytes))

    for title, fn in [
        ("jcs.json (RFC 8785 / spec 1.1) -- own JCS implementation", sec_jcs),
        ("b64.json (spec 1.2) -- own strict rule", sec_b64),
        ("ids.json (spec 1.3 / 4.3) -- own grammar", sec_ids),
        ("keys.json (spec 1.6 / 5.1)", sec_keys),
        ("entry-hash.json (spec 2.1)", sec_entry_hash),
        ("anchor-hash.json (spec 2.2 / 2.3 / 2.6)", sec_anchor_hash),
        ("log-vector-1 (spec 2.4 - 2.6) -- classical rules; ML-DSA signatures and quorums are NOT verified", sec_log),
        ("grant-sig.json (spec 4.2 / 4.5 / 4.7)", sec_grant_sig),
        ("authz.json (spec 4) -- own policy evaluator", sec_authz),
        ("detector.json (spec 3.4)", sec_detector),
        ("seal.json (spec 5) -- context, X25519, HKDF, AES-GCM, sender signature; ML-KEM stages skipped", sec_seal),
        ("VECTORS.md file digests", sec_digests),
    ]:
        section(title)
        guarded(title.split(" ")[0], fn)

    print(f"\nverify_vectors: PASS {COUNTS['PASS']}  FAIL {COUNTS['FAIL']}  SKIP {COUNTS['SKIP']}  (vectors: {vdir})")
    if COUNTS["FAIL"]:
        print("verify_vectors: FAILED")
        return 1
    print("verify_vectors: all classical checks passed; SKIP lines list what this verifier cannot check (ML-KEM-768, ML-DSA-65, detector). This proves agreement on the listed cases and nothing more.")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: python -I test/verify_vectors.py <vectors-dir>")
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
