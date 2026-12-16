"""HBEA encryption (project doc, Part 1 s.3; Figure 3 and the Appendix II structure).

Structure (assumptions A1, A4, A6 documented in the report):
  1. message processing: 256-bit block -> eight 32-bit segments -> initial
     permutation IP applied to the four pairs (A1)            [message.py]
  2. for each pair (L0, R0), 16 Feistel rounds:
         L(i) = R(i-1)
         R(i) = L(i-1) XOR F(R(i-1), K(i))        F = P(S(E(R) XOR K))
  3. after round 16 the halves are swapped (preoutput = R16 || L16), as in
     Appendix II, then the inverse initial permutation IP^-1 is applied.
  A6: all four pairs use the same round keys K1..K16.
"""

from .keyschedule import round_keys, NUM_ROUNDS
from .message import process_message, final_permutation
from .round_function import round_function
from .utils import validate_block_hex


def xor_hex32(a, b):
    """XOR two 32-bit values given as 8 hex characters."""
    return f"{int(a, 16) ^ int(b, 16):08x}"


def feistel_rounds(left, right, keys):
    """Run the Feistel rounds on one 64-bit pair (two 32-bit hex halves).
    Returns (L_final, R_final, per-round trace)."""
    trace = []
    for r, k in enumerate(keys, start=1):
        f_trace = round_function(right, k)
        new_right = xor_hex32(left, f_trace["output"])
        trace.append({
            "round": r, "left_in": left, "right_in": right, "round_key": k,
            "f_output": f_trace["output"], "left_out": right, "right_out": new_right,
            "f_trace": f_trace,
        })
        left, right = right, new_right
    return left, right, trace


def encrypt_with_round_keys(plaintext_hex, keys):
    """Encrypt one 256-bit block with an explicit list of 16 round keys
    (each 12 hex characters). Used by encrypt() and by tests that feed the
    engine the genuine DES round keys."""
    if len(keys) != NUM_ROUNDS:
        raise ValueError(f"expected {NUM_ROUNDS} round keys")
    pm = process_message(plaintext_hex)
    seg = pm["permuted_segments"]

    preoutput, pair_traces = [], []
    for p in range(4):
        l16, r16, rounds = feistel_rounds(seg[2 * p], seg[2 * p + 1], keys)
        preoutput += [r16, l16]                    # final swap: R16 || L16
        pair_traces.append({"pair": p + 1, "l0": seg[2 * p], "r0": seg[2 * p + 1],
                            "rounds": rounds, "l16": l16, "r16": r16})

    out_segments, fp_trace = final_permutation(preoutput)
    return {
        "plaintext": pm["plaintext"],
        "segments": pm["segments"],
        "ip_trace": pm["ip_trace"],
        "permuted_segments": seg,
        "pair_traces": pair_traces,
        "preoutput": preoutput,
        "fp_trace": fp_trace,
        "ciphertext_segments": out_segments,
        "ciphertext": "".join(out_segments),
    }


def encrypt(plaintext_hex, master_key_hex):
    """Full HBEA encryption: 64-hex plaintext + 64-hex master key -> result dict
    (see 'ciphertext' for the 64-hex ciphertext)."""
    keys = round_keys(master_key_hex)
    result = encrypt_with_round_keys(plaintext_hex, keys)
    result["round_keys"] = keys
    return result


def decrypt_with_round_keys(ciphertext_hex, keys):
    """Decrypt one 256-bit block. `keys` are K1..K16 in ENCRYPTION order.

    A Feistel network is undone by running the same engine with the round
    keys reversed (K16 first, K1 last). F is never inverted.
    """
    ciphertext = validate_block_hex(ciphertext_hex, "ciphertext")
    if len(keys) != NUM_ROUNDS:
        raise ValueError(f"expected {NUM_ROUNDS} round keys")
    run = encrypt_with_round_keys(ciphertext, list(reversed(keys)))
    return {
        "ciphertext": ciphertext,
        "ip_trace": run["ip_trace"],
        "permuted_segments": run["permuted_segments"],
        "pair_traces": run["pair_traces"],
        "preoutput": run["preoutput"],
        "fp_trace": run["fp_trace"],
        "plaintext_segments": run["ciphertext_segments"],
        "plaintext": run["ciphertext"],
    }


def decrypt(ciphertext_hex, master_key_hex):
    """Full HBEA decryption: 64-hex ciphertext + 64-hex master key."""
    keys = round_keys(master_key_hex)
    result = decrypt_with_round_keys(ciphertext_hex, keys)
    result["round_keys"] = keys
    return result