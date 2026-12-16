import pytest
from hbea.cipher import encrypt, encrypt_with_round_keys, feistel_rounds, xor_hex32
from hbea.keyschedule import round_keys
from hbea.tables import PC1_LEFT, PC1_RIGHT, PC2, KEY_ROTATIONS, permute
from hbea.utils import InvalidInputError, hex_to_bits, bits_to_hex

TC01_K = TC01_P = "0" * 64
TC02_K = TC02_P = "F" * 64
TC03_K = TC03_P = "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F"
TC04_K, TC04_P = TC03_K, "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1E"
TC05_K, TC05_P = "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1E", TC03_P


def des_round_keys(key_hex):
    """Genuine DES key schedule, built from the Wikipedia tables (test helper only)."""
    key = hex_to_bits(key_hex)
    c, d = permute(key, PC1_LEFT), permute(key, PC1_RIGHT)
    out = []
    for r in KEY_ROTATIONS:
        c, d = c[r:] + c[:r], d[r:] + d[:r]
        out.append(bits_to_hex(permute(c + d, PC2)))
    return out


def bit_diff(a_hex, b_hex):
    return bin(int(a_hex, 16) ^ int(b_hex, 16)).count("1")


# ---------- the Feistel wiring is checked against real DES ----------
def test_engine_with_genuine_des_keys_matches_des_test_vector():
    keys = des_round_keys("133457799bbcdff1")
    assert keys[0] == "1b02effc7072"
    r = encrypt_with_round_keys("0123456789abcdef" * 4, keys)
    assert r["ciphertext"] == "85e813540f0ab405" * 4


def test_engine_with_genuine_des_keys_second_vector():
    keys = des_round_keys("0e329232ea6d0d73")
    assert encrypt_with_round_keys("8787878787878787" * 4, keys)["ciphertext"] == "0" * 64


def test_round_one_matches_des_worked_example():
    keys = des_round_keys("133457799bbcdff1")
    r = encrypt_with_round_keys("0123456789abcdef" * 4, keys)
    first = r["pair_traces"][0]["rounds"][0]
    assert (first["left_in"], first["right_in"]) == ("cc00ccff", "f0aaf0aa")
    assert first["f_output"] == "234aa9bb"
    assert first["left_out"] == "f0aaf0aa" and first["right_out"] == "ef4a6544"


def test_feistel_swap_structure():
    keys = round_keys(TC03_K)
    l, r, tr = feistel_rounds("00112233", "44556677", keys)
    for step in tr:
        assert step["left_out"] == step["right_in"]          # L(i) = R(i-1)
    for prev, cur in zip(tr, tr[1:]):
        assert cur["left_in"] == prev["left_out"]            # state carries to next round
        assert cur["right_in"] == prev["right_out"]
    assert len(tr) == 16


def test_xor_hex32():
    assert xor_hex32("cc00ccff", "234aa9bb") == "ef4a6544"


# ---------- HBEA encryption (our key schedule) ----------
def test_ciphertext_is_256_bits_and_differs_from_plaintext():
    r = encrypt(TC03_P, TC03_K)
    assert len(r["ciphertext"]) == 64
    int(r["ciphertext"], 16)
    assert r["ciphertext"] != TC03_P.lower()
    assert len(r["ciphertext_segments"]) == 8 and len(r["round_keys"]) == 16


def test_encryption_is_deterministic_and_case_insensitive():
    assert encrypt(TC03_P, TC03_K)["ciphertext"] == encrypt(TC03_P.lower(), TC03_K.lower())["ciphertext"]


def test_trace_has_four_pairs_of_sixteen_rounds():
    r = encrypt(TC03_P, TC03_K)
    assert len(r["pair_traces"]) == 4
    assert all(len(p["rounds"]) == 16 for p in r["pair_traces"])


def test_invalid_inputs_rejected_cleanly():
    with pytest.raises(InvalidInputError):
        encrypt("ABCD", TC03_K)                  # plaintext too short
    with pytest.raises(InvalidInputError):
        encrypt("Z" * 64, TC03_K)                # non-hex plaintext
    with pytest.raises(InvalidInputError):
        encrypt(TC03_P, "00")                    # key too short


def test_wrong_number_of_round_keys_rejected():
    with pytest.raises(ValueError):
        encrypt_with_round_keys(TC03_P, ["000000000000"] * 15)


# ---------- documented properties (evidence for Part 2) ----------
def test_tc01_all_four_pairs_encrypt_identically():
    # All-zero plaintext: the four 64-bit pairs are equal, use the same keys (A6) -> equal outputs.
    c = encrypt(TC01_P, TC01_K)["ciphertext"]
    assert len({c[i:i + 16] for i in range(0, 64, 16)}) == 1


def test_tc03_vs_tc04_change_is_confined_to_last_pair():
    a = encrypt(TC03_P, TC03_K)["ciphertext"]
    b = encrypt(TC04_P, TC04_K)["ciphertext"]
    assert a[:48] == b[:48]                      # first three 64-bit pairs identical
    assert a[48:] != b[48:]                      # only the last pair changed
    assert bit_diff(a, b) > 0


def test_tc03_vs_tc05_one_key_bit_changes_ciphertext():
    a = encrypt(TC03_P, TC03_K)["ciphertext"]
    b = encrypt(TC05_P, TC05_K)["ciphertext"]
    assert a != b
    