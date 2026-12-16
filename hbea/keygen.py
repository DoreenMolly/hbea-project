"""Key generation and key preprocessing (project doc, Part 1, section 1)."""

import hashlib

from .utils import split_segments


def sha256_digest_hex(identity: str) -> str:
    """UTF-8 encode the identity string and return its SHA-256 digest as
    64 lowercase hex characters (256 bits). (Doc: Part 1 s.1, procedure step 1-2.)"""
    if not isinstance(identity, str) or identity == "":
        raise ValueError("identity string must be a non-empty string")
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def derive_key_segments(master_key_hex: str) -> list[str]:
    """Split a 256-bit master key (64 hex chars) into eight 32-bit segments,
    left to right (Key-Seg1 .. Key-Seg8). (Doc: Part 1 s.1, procedure step 2.)"""
    return split_segments(master_key_hex)


def generate_key(identity: str) -> tuple[str, list[str]]:
    """Convenience wrapper: identity string -> (master key hex, eight segments)."""
    master = sha256_digest_hex(identity)
    return master, derive_key_segments(master)