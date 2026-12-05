"""Public smoke tests for OpenSSH key signature armour."""

from __future__ import annotations

import base64
import hashlib
import hmac

import pytest

from sshsig import (
    STAGES,
    check_namespace,
    digest_of,
    frame,
    parse_armor,
    parse_blob,
    read_string,
    signed_data,
    verify_armored,
    verify_signature,
)

MSG = "release-2026-11-19"
PUB = "0a1b2c3d" * 8
ALLOWED = ("file", "git")


def chunks(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def payload(namespace="file", alg="sha256", message=MSG, sign_alg="sha256"):
    return (
        b"SSHSIG"
        + chunks(namespace.encode("ascii"))
        + chunks(b"")
        + chunks(alg.encode("ascii"))
        + chunks(hashlib.new(sign_alg, message.encode("ascii")).digest())
    )


def seal(namespace="file", alg="sha256", pubkey=PUB, message=MSG, ver=1,
         magic=b"SSHSIG", reserved=""):
    signed = payload(namespace, alg, message)
    digest = hmac.new(bytes.fromhex(pubkey), signed, hashlib.sha256).digest()
    return (
        magic.hex()
        + "%02x" % ver
        + frame(pubkey)
        + frame(namespace.encode("ascii").hex())
        + frame(reserved.encode("ascii").hex())
        + frame(alg.encode("ascii").hex())
        + frame(digest.hex())
    )


def armor(raw_hex, width=70):
    body = base64.b64encode(bytes.fromhex(raw_hex)).decode("ascii")
    lines = [body[index:index + width] for index in range(0, len(body), width)]
    return "\n".join(["-----BEGIN SSH SIGNATURE-----"] + lines + ["-----END SSH SIGNATURE-----"])


def test_armour_is_three_lines_of_strict_base64() -> None:
    text = armor(seal())
    parsed = parse_armor(text)
    assert parsed["raw"] == seal()
    assert parsed["lines"] == 2
    for broken in (
        text.replace("-----BEGIN SSH SIGNATURE-----", "-----BEGIN SSH SIGNATURE----"),
        text + "\ntrailing",
        text.replace("\n", "\n\n"),
        text.replace(text.split("\n")[1], text.split("\n")[1][:-2]),
        text.replace(text.split("\n")[1], text.split("\n")[1] + "!"),
        "\n".join(text.split("\n")[:2]),
        "",
    ):
        with pytest.raises(ValueError):
            parse_armor(broken)


def test_blob_layout_is_length_prefixed_and_closed() -> None:
    blob = parse_blob(seal())
    assert blob["namespace"] == "file"
    assert blob["alg"] == "sha256"
    assert blob["pubkey"] == PUB
    assert blob["reserved"] == ""
    assert len(blob["signature"]) == 64
    assert frame("") == "00000000"
    assert frame("0a0b") == "000000020a0b"
    raw, offset = read_string(bytes.fromhex("000000020a0bff"), 0)
    assert raw == bytes.fromhex("0a0b")
    assert offset == 6
    for broken in (
        seal(magic=b"SSHxxx"),
        seal(magic=b"SK"),
        seal(ver=2),
        seal(alg="sha1"),
        seal(pubkey="0a"),
        seal() + "00",
        seal(reserved="r"),
        seal()[:-2],
    ):
        with pytest.raises(ValueError):
            parse_blob(broken)


def test_namespaces_are_matched_whole() -> None:
    blob = parse_blob(seal())
    assert check_namespace(blob, ALLOWED)["namespace"] == "file"
    assert check_namespace(blob, ("git",))["reason"] == "namespace_mismatch"
    assert check_namespace(blob, ())["reason"] == "no_namespace_policy"
    prefixed = parse_blob(seal(namespace="file2"))
    assert check_namespace(prefixed, ALLOWED)["reason"] == "namespace_mismatch"
    run = verify_armored(armor(seal(namespace="file2")), MSG, ALLOWED)
    assert run["stage"] == "namespace"
    assert run["reason"] == "namespace_mismatch"
    assert run["stages"] == ["armor", "blob", "namespace"]


def test_signed_bytes_cover_namespace_reserved_algorithm_and_digest() -> None:
    expected = (
        b"SSHSIG".hex()
        + frame("file".encode("ascii").hex())
        + frame("")
        + frame("sha256".encode("ascii").hex())
        + frame(hashlib.sha256(MSG.encode("ascii")).hexdigest())
    )
    assert signed_data("file", "", "sha256", MSG) == expected
    assert digest_of("sha512", MSG) == hashlib.sha512(MSG.encode("ascii")).digest()
    blob = parse_blob(seal())
    assert verify_signature(blob, MSG)["digest"] == hashlib.sha256(MSG.encode("ascii")).hexdigest()
    assert verify_signature(blob, MSG + "x")["reason"] == "bad_signature"
    assert verify_signature(blob, "other message")["reason"] == "bad_signature"
    changed = dict(blob, signature="0" * 64)
    assert verify_signature(changed, MSG)["reason"] == "bad_signature"


def test_verification_walks_every_stage() -> None:
    text = armor(seal())
    accepted = verify_armored(text, MSG, ALLOWED)
    assert accepted["state"] == "accepted"
    assert accepted["stage"] == "emit"
    assert accepted["stages"] == list(STAGES)
    assert accepted["namespace"] == "file"
    assert accepted["alg"] == "sha256"
    assert accepted["pubkey"] == PUB
    assert verify_armored(text, MSG, ALLOWED) == accepted
    assert verify_armored(armor(seal(magic=b"SSHxxx")), MSG, ALLOWED)["stages"] == ["armor", "blob"]
    assert verify_armored(armor(seal(alg="sha1")), MSG, ALLOWED)["stage"] == "blob"
    wrong = verify_armored(text, MSG + "!", ALLOWED)
    assert wrong["stage"] == "signature"
    assert wrong["reason"] == "bad_signature"
    assert wrong["stages"] == ["armor", "blob", "namespace", "hash", "signature"]
    assert wrong["namespace"] == ""
    broken = verify_armored("not armour", MSG, ALLOWED)
    assert broken["stage"] == "armor"
    assert broken["stages"] == ["armor"]