"""Message processing (project doc, Part 1, section 2).

ASSUMPTION A1 (documented in the report): the instructor-named table source
(Wikipedia "DES supplementary material") gives ONE 64-bit initial permutation
(IP), not the eight tables IP1..IP8 that Figure 2 mentions. So the eight
32-bit segments are grouped into four consecutive pairs
    (M-Seg1,M-Seg2) (M-Seg3,M-Seg4) (M-Seg5,M-Seg6) (M-Seg7,M-Seg8)
and IP is applied to each 64-bit pair. This also matches Figure 3, which feeds
M-Seg1 and M-Seg2 into one Feistel round (left half / right half).
"""

from .tables import IP, IP_INV, permute
from .utils import (InvalidInputError, validate_block_hex, split_segments,
                    hex_to_bits, bits_to_hex)


def _check_segments(segments):
    if len(segments) != 8 or any(len(s) != 8 for s in segments):
        raise InvalidInputError("expected eight 8-hex-character (32-bit) segments")
    for s in segments:
        int(s, 16)  # raises ValueError if not hex


def _permute_pairs(segments, table):
    """Join segments (1,2),(3,4),(5,6),(7,8) into 64-bit blocks, apply `table`,
    split back into 32-bit halves. Returns (new_segments, trace)."""
    _check_segments(segments)
    out, trace = [], []
    for k in range(0, 8, 2):
        block_in = segments[k] + segments[k + 1]                 # 16 hex = 64 bits
        block_out = bits_to_hex(permute(hex_to_bits(block_in), table))
        out += [block_out[:8], block_out[8:]]
        trace.append({"pair": k // 2 + 1, "input": block_in, "output": block_out})
    return out, trace


def initial_permutation(segments):
    return _permute_pairs(segments, IP)


def final_permutation(segments):
    """Inverse of initial_permutation (uses IP^-1); needed for decryption/end of encryption."""
    return _permute_pairs(segments, IP_INV)


def process_message(plaintext_hex):
    """Doc Part 1 s.2 procedure: read one 256-bit block, split into eight 32-bit
    segments (M-Seg1..M-Seg8), apply the initial permutation. Returns a dict
    with every intermediate value so it can be logged in the test report."""
    plaintext = validate_block_hex(plaintext_hex, "plaintext")
    segments = split_segments(plaintext)
    permuted, trace = initial_permutation(segments)
    return {"plaintext": plaintext, "segments": segments,
            "ip_trace": trace, "permuted_segments": permuted}