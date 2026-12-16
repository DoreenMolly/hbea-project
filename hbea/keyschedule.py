"""Key schedule (project doc, Part 1 s.1 'Key preprocessing' + s.3 step 2).

The project document does NOT define how the 48-bit round keys are obtained from
the 256-bit master key (it says the schedule "must define" this). We therefore
document these assumptions:

 A3 (reading of Figure 1): key preprocessing takes TWO 32-bit key segments,
    expands each 32->48 (table E), XORs them, passes the 48 bits through the
    eight S-boxes (-> 32 bits) giving a processed segment "Key-Seg'".
    The 48-bit ROUND KEY is then E(Key-Seg')  (32 -> 48 again), because the
    round function XORs the key with the 48-bit E(R).
 A4 (rounds): 16 Feistel rounds, round keys K1..K16 (Appendix II shows 16
    rounds; its 'Key 0' label is treated as a labelling slip). Decryption uses
    K16 first and K1 last.
 A5 (which segments): round r uses segment a = (r-1) mod 8 and
    b = (a+1) mod 8 for rounds 1-8, b = (a+3) mod 8 for rounds 9-16.
    This gives 16 different segment pairs and uses every segment in 4 rounds.
"""

from .round_function import _xor_bits
from .tables import E, permute, sbox_lookup
from .utils import hex_to_bits, bits_to_hex, split_segments, validate_block_hex

NUM_ROUNDS = 16


def segment_pair_for_round(r):
    """Round r (1..16) -> (a, b): 0-based indices of the two key segments used."""
    if not 1 <= r <= NUM_ROUNDS:
        raise ValueError("round must be between 1 and 16")
    a = (r - 1) % 8
    b = (a + (1 if r <= 8 else 3)) % 8
    return a, b


def preprocess_key_segments(seg_a_hex, seg_b_hex):
    """Figure 1 pipeline for one round. Returns every intermediate value."""
    ea = permute(hex_to_bits(seg_a_hex), E)                    # 48 bits
    eb = permute(hex_to_bits(seg_b_hex), E)                    # 48 bits
    xored = _xor_bits(ea, eb)                                  # 48 bits
    groups = [xored[6 * i:6 * i + 6] for i in range(8)]
    sbox_bits = "".join(sbox_lookup(i, g) for i, g in enumerate(groups))   # 32 bits
    round_key_bits = permute(sbox_bits, E)                     # 48 bits
    return {
        "expanded_a": bits_to_hex(ea),
        "expanded_b": bits_to_hex(eb),
        "xor": bits_to_hex(xored),
        "key_seg_prime": bits_to_hex(sbox_bits),               # 32-bit Key-Seg'
        "round_key": bits_to_hex(round_key_bits),              # 48-bit round key
    }


def key_schedule(master_key_hex):
    """Return a list of 16 dicts (round 1..16), each with the segments used,
    all intermediate values and the 48-bit round key (12 hex chars)."""
    master = validate_block_hex(master_key_hex, "master key")
    segs = split_segments(master)
    trace = []
    for r in range(1, NUM_ROUNDS + 1):
        a, b = segment_pair_for_round(r)
        t = preprocess_key_segments(segs[a], segs[b])
        trace.append({"round": r, "key_seg_a": a + 1, "key_seg_b": b + 1, **t})
    return trace


def round_keys(master_key_hex):
    """Just the 16 round keys K1..K16 as 12-hex-character strings."""
    return [t["round_key"] for t in key_schedule(master_key_hex)]