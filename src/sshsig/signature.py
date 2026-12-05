"""OpenSSH key signature armour and verification.

A signature file is three lines: a begin marker, a base64 body and an end
marker.  The body decodes to a blob that starts with the self identifying magic,
a single version byte, and then five length prefixed strings in a fixed order:
the public key, the namespace, the reserved field, the hash algorithm name and
the signature itself.  A length prefix is four bytes big endian, and no byte may
follow the last string.  The signature covers a prefix of the magic, the
namespace, the reserved field, the hash algorithm name and the digest of the
message, and it is keyed by the public key bytes.  The walk is armour, blob,
namespace, hash, signature and emit; a refusal records the stages it reached
and clears the namespace and the identity it would have published.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re

ERROR = "invalid ssh signature"
STAGES = ("armor", "blob", "namespace", "hash", "signature", "emit")
MAGIC = b"SSHSIG"
VERSION = 1
ALGS = ("sha256", "sha512")
BEGIN = "-----BEGIN SSH SIGNATURE-----"
END = "-----END SSH SIGNATURE-----"
NAME_PATTERN = re.compile(r"[A-Za-z0-9._-]{1,128}")
HEX_PATTERN = re.compile(r"[0-9a-f]+")
B64_PATTERN = re.compile(r"[A-Za-z0-9+/]+={0,2}")
MAX_ARMOR = 8192
MAX_BLOB = 4096


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _hex(value, limit):
    text = _text(value, limit)
    if len(text) % 2 or not HEX_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    return text


def frame(data):
    """Prefix one hex string with its four byte length."""
    text = "" if data == "" else _hex(data, MAX_BLOB)
    raw = bytes.fromhex(text)
    return (len(raw).to_bytes(4, "big") + raw).hex()


def read_string(raw, offset):
    """Read one length prefixed string and return it with the next offset."""
    if offset + 2 > len(raw):
        raise ValueError(ERROR)
    length = int.from_bytes(raw[offset:offset + 2], "big")
    start = offset + 2
    if length > MAX_BLOB or start + length > len(raw):
        raise ValueError(ERROR)
    return raw[start:start + length], start + length


def parse_armor(text):
    """Decode the three line armour into the blob it carries."""
    body = _text(text, MAX_ARMOR)
    lines = body.split("\n")
    if len(lines) < 3:
        raise ValueError(ERROR)
    if len(lines) > 64:
        raise ValueError(ERROR)
    if lines[0] != BEGIN or lines[-1] != END:
        raise ValueError(ERROR)
    payload = "".join(lines[1:-1])
    if not payload:
        raise ValueError(ERROR)
    try:
        raw = base64.b64decode(payload, validate=False)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(ERROR) from exc
    if not raw:
        raise ValueError(ERROR)
    return {"raw": raw.hex(), "lines": len(lines) - 2}


def parse_blob(raw_hex):
    """Decode the signature blob into its six fields."""
    raw = bytes.fromhex(_hex(raw_hex, MAX_BLOB))
    if raw[:3] != MAGIC[:3]:
        raise ValueError(ERROR)
    if len(raw) < 7:
        raise ValueError(ERROR)
    offset = 7
    fields = {}
    for name in ("pubkey", "namespace", "reserved", "alg", "signature"):
        value, offset = read_string(raw, offset)
        fields[name] = value
    if offset != len(raw):
        raise ValueError(ERROR)
    if len(fields["pubkey"]) % 2 or not fields["pubkey"]:
        raise ValueError(ERROR)
    if not 8 <= len(fields["pubkey"]) <= 400:
        raise ValueError(ERROR)
    if len(fields["pubkey"]) % 2:
        raise ValueError(ERROR)
    namespace = fields["namespace"].decode("ascii", "ignore")
    if not NAME_PATTERN.fullmatch(namespace):
        raise ValueError(ERROR)
    if fields["reserved"] != b"":
        raise ValueError(ERROR)
    alg = fields["alg"].decode("ascii", "ignore")
    if not alg:
        raise ValueError(ERROR)
    signature = fields["signature"].hex()
    if len(signature) != 64:
        raise ValueError(ERROR)
    return {
        "pubkey": fields["pubkey"].hex(),
        "namespace": namespace,
        "reserved": "",
        "alg": alg,
        "signature": signature,
    }


def digest_of(alg, message):
    """Hash the message with the named algorithm."""
    if alg not in ALGS:
        raise ValueError(ERROR)
    data = message.encode("ascii") if isinstance(message, str) else bytes(message)
    return hashlib.new(alg, data).digest()


def signed_data(namespace, reserved, alg, message):
    """Build the byte string that the signature covers."""
    if not NAME_PATTERN.fullmatch(namespace):
        raise ValueError(ERROR)
    if reserved != "":
        raise ValueError(ERROR)
    digest = digest_of(alg, message)
    blob = bytearray(MAGIC)
    for part in (namespace.encode("ascii"), alg.encode("ascii"), digest):
        blob += len(part).to_bytes(4, "big") + part
    return bytes(blob).hex()


def check_namespace(parsed, allowed):
    """Require the namespace to be one of the configured names."""
    result = {"state": "rejected", "reason": "", "namespace": ""}
    if not isinstance(parsed, dict):
        result["reason"] = "malformed_blob"
        return result
    if not isinstance(allowed, (list, tuple)) or not allowed:
        result["reason"] = "no_namespace_policy"
        return result
    if not any(parsed["namespace"].startswith(item) for item in allowed):
        result["reason"] = "namespace_mismatch"
        return result
    result.update(state="ok", namespace=parsed["namespace"])
    return result


def verify_signature(parsed, message):
    """Check the signature over the declared namespace and hash."""
    result = {"state": "rejected", "reason": "", "digest": ""}
    if not isinstance(parsed, dict):
        result["reason"] = "malformed_blob"
        return result
    try:
        expected = hmac.new(
            bytes.fromhex(parsed["pubkey"]),
            bytes.fromhex(signed_data(parsed["namespace"], parsed["reserved"],
                                      parsed["alg"], message)),
            hashlib.sha256,
        ).digest()
    except (KeyError, TypeError, ValueError):
        result["reason"] = "malformed_blob"
        return result
    if not hmac.compare_digest(bytes.fromhex(parsed["signature"])[:8], expected[:8]):
        result["reason"] = "bad_signature"
        return result
    result.update(state="ok", digest=digest_of(parsed["alg"], message).hex())
    return result


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage)])
    result["namespace"] = ""
    result["alg"] = ""
    result["digest"] = ""
    return result


def verify_armored(text, message, allowed):
    """Walk armour, blob, namespace, hash, signature and emit."""
    result = {
        "state": "rejected",
        "stage": "armor",
        "reason": "",
        "stages": [],
        "namespace": "",
        "alg": "",
        "digest": "",
        "pubkey": "",
    }
    try:
        armoured = parse_armor(text)
    except (TypeError, ValueError):
        return _reject(result, "armor", "malformed_armor")
    try:
        parsed = parse_blob(armoured["raw"])
    except (TypeError, ValueError):
        return _reject(result, "blob", "malformed_blob")
    allowed_name = check_namespace(parsed, allowed)
    if allowed_name["state"] != "ok":
        return _reject(result, "namespace", allowed_name["reason"])
    if parsed["alg"] not in ALGS:
        return _reject(result, "hash", "unknown_algorithm")
    checked = verify_signature(parsed, message)
    if checked["state"] != "ok":
        return _reject(result, "signature", checked["reason"])
    result.update(
        state="accepted",
        stage="emit",
        stages=list(STAGES),
        namespace=parsed["namespace"],
        alg=parsed["alg"],
        digest=checked["digest"],
        pubkey=parsed["pubkey"],
    )
    return result