"""Public interface for the sec13-ssh-key-signature exercise."""

from .signature import (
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

__all__ = [
    "STAGES",
    "check_namespace",
    "digest_of",
    "frame",
    "parse_armor",
    "parse_blob",
    "read_string",
    "signed_data",
    "verify_armored",
    "verify_signature",
]