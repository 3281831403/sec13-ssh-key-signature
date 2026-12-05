"""OpenSSH key signature armour and verification.

A signature file is three lines: a begin marker, a base64 body and an end
marker.  The body decodes to a blob that starts with the self identifying magic,
a single version byte, and then five length prefixed strings in a fixed order:
the public key, the namespace, the reserved field, the hash algorithm name and
the signature itself.  A length prefix is four bytes big endian, and no byte may
follow the last string.  The signature covers the raw magic followed by the
length prefixed namespace, reserved field, algorithm name and message digest,
and it is keyed by the public key bytes.  The walk is armour, blob,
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
    """Read one four-byte big-endian length prefixed string."""
    if offset + 4 > len(raw):
        raise ValueError(ERROR)
    length = int.from_bytes(raw[offset:offset + 4], "big")
    start = offset + 4
    if length > MAX_BLOB or start + length > len(raw):
        raise ValueError(ERROR)
    return raw[start:start + length], start + length


def parse_armor(text):
    """Decode the strict three-part armour into the blob it carries.

    The first and last lines are the markers; the lines between them are one
    or more non-empty lines of standard base64.  Empty lines, marker drift and
    any content after the end marker are rejected.  The joined body must be
    canonical standard base64 (alphabet, padding and a round trip all checked)
    so truncated or character-injected bodies cannot slip through.
    """
    body = _text(text, MAX_ARMOR)
    lines = body.split("\n")
    if len(lines) < 3:
        raise ValueError(ERROR)
    if lines[0] != BEGIN or lines[-1] != END:
        raise ValueError(ERROR)
    middle = lines[1:-1]
    if any(not line for line in middle):
        raise ValueError(ERROR)
    payload = "".join(middle)
    if not B64_PATTERN.fullmatch(payload) or len(payload) % 4:
        raise ValueError(ERROR)
    try:
        raw = base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(ERROR) from exc
    if not raw or base64.b64encode(raw).decode("ascii") != payload:
        raise ValueError(ERROR)
    return {"raw": raw.hex(), "lines": len(middle)}


def parse_blob(raw_hex):
    """Decode the signature blob into its five fields plus the framing values.

    Layout: six byte magic, one version byte, then five four-byte-BE length
    prefixed strings in order (public key, namespace, reserved, algorithm,
    signature) with no trailing bytes.
    """
    raw = bytes.fromhex(_hex(raw_hex, MAX_BLOB))
    if len(raw) < len(MAGIC) + 1:
        raise ValueError(ERROR)
    if raw[: len(MAGIC)] != MAGIC:
        raise ValueError(ERROR)
    if raw[len(MAGIC)] != VERSION:
        raise ValueError(ERROR)
    offset = len(MAGIC) + 1
    fields = {}
    for name in ("pubkey", "namespace", "reserved", "alg", "signature"):
        value, offset = read_string(raw, offset)
        fields[name] = value
    if offset != len(raw):
        raise ValueError(ERROR)
    pubkey = fields["pubkey"]
    if not pubkey or not 8 <= len(pubkey) <= 400:
        raise ValueError(ERROR)
    try:
        namespace = fields["namespace"].decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError(ERROR) from exc
    if not NAME_PATTERN.fullmatch(namespace):
        raise ValueError(ERROR)
    if fields["reserved"] != b"":
        raise ValueError(ERROR)
    try:
        alg = fields["alg"].decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError(ERROR) from exc
    if alg not in ALGS:
        raise ValueError(ERROR)
    if len(fields["signature"]) != 32:
        raise ValueError(ERROR)
    return {
        "pubkey": pubkey.hex(),
        "namespace": namespace,
        "reserved": "",
        "alg": alg,
        "signature": fields["signature"].hex(),
    }


def digest_of(alg, message):
    """Hash the message with the named algorithm."""
    if alg not in ALGS:
        raise ValueError(ERROR)
    data = message.encode("ascii") if isinstance(message, str) else bytes(message)
    return hashlib.new(alg, data).digest()


def signed_data(namespace, reserved, alg, message):
    """Build the byte string that the signature covers.

    The magic is emitted raw; the namespace, reserved field, algorithm name
    and message digest are each prefixed with a four byte big-endian length.
    The reserved field is always the empty string, so its framing is the four
    zero bytes ``00000000``.
    """
    if not NAME_PATTERN.fullmatch(namespace):
        raise ValueError(ERROR)
    if reserved != "":
        raise ValueError(ERROR)
    digest = digest_of(alg, message)
    parts = [
        MAGIC,
        len(namespace.encode("ascii")).to_bytes(4, "big") + namespace.encode("ascii"),
        len(reserved.encode("ascii")).to_bytes(4, "big") + reserved.encode("ascii"),
        len(alg.encode("ascii")).to_bytes(4, "big") + alg.encode("ascii"),
        len(digest).to_bytes(4, "big") + digest,
    ]
    return b"".join(parts).hex()


def check_namespace(parsed, allowed):
    """Require the namespace to equal one of the configured names exactly.

    Prefix matching is deliberately not used: ``file2`` must not satisfy a
    policy containing ``file``.
    """
    result = {"state": "rejected", "reason": "", "namespace": ""}
    if not isinstance(parsed, dict):
        result["reason"] = "malformed_blob"
        return result
    if not isinstance(allowed, (list, tuple)) or not allowed:
        result["reason"] = "no_namespace_policy"
        return result
    if not any(parsed["namespace"] == item for item in allowed):
        result["reason"] = "namespace_mismatch"
        return result
    result.update(state="ok", namespace=parsed["namespace"])
    return result


def verify_signature(parsed, message):
    """Check the full 32 byte signature over the declared namespace and hash."""
    result = {"state": "rejected", "reason": "", "digest": ""}
    if not isinstance(parsed, dict):
        result["reason"] = "malformed_blob"
        return result
    try:
        key = bytes.fromhex(parsed["pubkey"])
        signed = bytes.fromhex(signed_data(
            parsed["namespace"], parsed["reserved"], parsed["alg"], message))
        signature = bytes.fromhex(parsed["signature"])
        expected = hmac.new(key, signed, hashlib.sha256).digest()
    except (KeyError, TypeError, ValueError):
        result["reason"] = "malformed_blob"
        return result
    # Compare the whole signature, never a prefix.
    if len(signature) != len(expected) or not hmac.compare_digest(signature, expected):
        result["reason"] = "bad_signature"
        return result
    result.update(state="ok", digest=digest_of(parsed["alg"], message).hex())
    return result


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    # The walk stops at `stage`, and the echo records every stage reached
    # including the stage at which it stopped.
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    result["namespace"] = ""
    result["alg"] = ""
    result["digest"] = ""
    result["pubkey"] = ""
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