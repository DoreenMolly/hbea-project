import pytest
from hbea.tables import (IP, IP_INV, E, P, PC1_LEFT, PC1_RIGHT, PC2, KEY_ROTATIONS,
                         SBOXES, permute, sbox_lookup)
from hbea.utils import hex_to_bits, bits_to_hex


# ---- structural checks (catch typos in the tables) ----
def test_table_sizes():
    assert len(IP) == 64 and len(IP_INV) == 64
    assert len(E) == 48 and len(P) == 32 and len(PC2) == 48
    assert len(PC1_LEFT) == 28 and len(PC1_RIGHT) == 28
    assert len(KEY_ROTATIONS) == 16 and sum(KEY_ROTATIONS) == 28
    assert len(SBOXES) == 8


def test_ip_ipinv_are_permutations_of_1_to_64():
    assert sorted(IP) == list(range(1, 65))
    assert sorted(IP_INV) == list(range(1, 65))


def test_p_is_permutation_of_1_to_32():
    assert sorted(P) == list(range(1, 33))


def test_expansion_uses_every_input_bit_and_duplicates_16():
    assert set(E) == set(range(1, 33))
    dup = [b for b in range(1, 33) if E.count(b) == 2]
    assert len(dup) == 16 and all(E.count(b) in (1, 2) for b in range(1, 33))


def test_ip_inverse_undoes_ip():
    bits = hex_to_bits("0123456789abcdef")
    assert permute(permute(bits, IP), IP_INV) == bits


def test_each_sbox_row_contains_0_to_15_once():
    for box in SBOXES:
        assert len(box) == 4
        for row in box:
            assert sorted(row) == list(range(16))


def test_sbox_wikipedia_worked_example():
    # Wikipedia: input 011011 on S5 -> row 01, col 1101 -> 9 = 1001
    assert sbox_lookup(4, "011011") == "1001"


def test_sbox_rejects_bad_input():
    with pytest.raises(ValueError):
        sbox_lookup(0, "0110")
    with pytest.raises(ValueError):
        sbox_lookup(0, "01x011")


def test_expansion_wikipedia_example():
    # 5th input bit appears in output positions 6 and 8
    assert E[5] == 5 and E[7] == 5


# ---- end-to-end check: a reference DES built ONLY from these tables ----
def _des_encrypt(key_hex, pt_hex):
    key = hex_to_bits(key_hex)
    c = permute(key, PC1_LEFT)
    d = permute(key, PC1_RIGHT)
    subkeys = []
    for r in KEY_ROTATIONS:
        c, d = c[r:] + c[:r], d[r:] + d[:r]
        subkeys.append(permute(c + d, PC2))
    bits = permute(hex_to_bits(pt_hex), IP)
    L, R = bits[:32], bits[32:]
    for k in subkeys:
        x = int(permute(R, E), 2) ^ int(k, 2)
        x = f"{x:048b}"
        s = "".join(sbox_lookup(i, x[6 * i:6 * i + 6]) for i in range(8))
        f = permute(s, P)
        L, R = R, f"{int(L, 2) ^ int(f, 2):032b}"
    return bits_to_hex(permute(R + L, IP_INV))


def test_reference_des_matches_published_test_vector():
    # Classic DES test vector: key 133457799BBCDFF1, plaintext 0123456789ABCDEF
    assert _des_encrypt("133457799bbcdff1", "0123456789abcdef") == "85e813540f0ab405"


def test_reference_des_second_vector():
    assert _des_encrypt("0e329232ea6d0d73", "8787878787878787") == "0000000000000000"