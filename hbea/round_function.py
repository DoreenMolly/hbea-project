"""Round function F(R, K) = P( S( E(R) XOR K ) )  (project doc, Part 1, section 3).

Input : R  = 32-bit value (8 hex chars), K = 48-bit round key (12 hex chars)
Output: 32-bit value (8 hex chars)

Stages (each one is recorded in the returned trace so it can be printed in the
functional test report):
    1. expansion  E : 32 -> 48 bits
    2. XOR with the 48-bit round key
    3. split into eight 6-bit groups, S-box i maps group i : 6 -> 4 bits (x8)
    4. permutation P on the 32 resulting bits
"""

from .tables import E, P, permute, sbox_lookup
from .utils import InvalidInputError, hex_to_bits, bits_to_hex

HEX = set("0123456789abcdefABCDEF")


def _check_hex(value, n_chars, name):
    if not isinstance(value, str) or len(value) != n_chars or set(value) - HEX:
        raise InvalidInputError(f"{name} must be exactly {n_chars} hex characters")
    return value.lower()


def _xor_bits(a, b):
    if len(a) != len(b):
        raise InvalidInputError("XOR operands must have the same bit length")
    return "".join("1" if x != y else "0" for x, y in zip(a, b))


def round_function(r_hex, key48_hex):
    """Return a dict with every intermediate value plus the final 'output' (hex)."""
    r_hex = _check_hex(r_hex, 8, "R (32-bit half)")
    key48_hex = _check_hex(key48_hex, 12, "round key (48-bit)")

    expanded = permute(hex_to_bits(r_hex), E)                  # 48 bits
    xored = _xor_bits(expanded, hex_to_bits(key48_hex))        # 48 bits
    groups = [xored[6 * i:6 * i + 6] for i in range(8)]        # 8 x 6 bits
    sbox_out = [sbox_lookup(i, g) for i, g in enumerate(groups)]   # 8 x 4 bits
    sbox_bits = "".join(sbox_out)                              # 32 bits
    permuted = permute(sbox_bits, P)                           # 32 bits

    return {
        "input_r": r_hex,
        "round_key": key48_hex,
        "expanded": bits_to_hex(expanded),
        "xor": bits_to_hex(xored),
        "sbox_groups": groups,
        "sbox_output_bits": sbox_out,
        "sbox_output": bits_to_hex(sbox_bits),
        "output": bits_to_hex(permuted),
    }


def f(r_hex, key48_hex):
    """Just the 32-bit result, as 8 hex characters."""
    return round_function(r_hex, key48_hex)["output"]