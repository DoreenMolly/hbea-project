"""Hex/bit helpers and input validation for HBEA (256-bit blocks)."""

HEX_DIGITS = set("0123456789abcdefABCDEF")
BLOCK_HEX_LEN = 64      # 256 bits / 4 bits per hex digit
SEGMENT_HEX_LEN = 8     # 32 bits / 4 bits per hex digit


class InvalidInputError(ValueError):
    """Raised when a hex input has the wrong length or non-hex characters."""


def validate_block_hex(s: str, name: str = "value") -> str:
    """Return s normalised to lowercase if it is exactly 64 hex chars."""
    if not isinstance(s, str):
        raise InvalidInputError(f"{name} must be a string")
    if len(s) != BLOCK_HEX_LEN:
        raise InvalidInputError(
            f"{name} must be exactly {BLOCK_HEX_LEN} hex characters, got {len(s)}"
        )
    bad = [c for c in s if c not in HEX_DIGITS]
    if bad:
        raise InvalidInputError(f"{name} contains non-hex character(s): {bad[:3]}")
    return s.lower()


def hex_to_bytes(s: str, name: str = "value") -> bytes:
    return bytes.fromhex(validate_block_hex(s, name))


def bytes_to_hex(b: bytes) -> str:
    return b.hex()


def split_segments(hex64: str) -> list[str]:
    """Split a 64-char hex block into eight 8-char (32-bit) segments, left to right."""
    h = validate_block_hex(hex64)
    return [h[i:i + SEGMENT_HEX_LEN] for i in range(0, BLOCK_HEX_LEN, SEGMENT_HEX_LEN)]


def hex_to_bits(h: str) -> str:
    """Hex string -> string of '0'/'1', 4 bits per hex digit (keeps leading zeros)."""
    return "".join(f"{int(c, 16):04b}" for c in h)


def bits_to_hex(bits: str) -> str:
    if len(bits) % 4 != 0:
        raise InvalidInputError("bit string length must be a multiple of 4")
    return "".join(f"{int(bits[i:i+4], 2):x}" for i in range(0, len(bits), 4))