import random
import pytest
from hbea.cipher import encrypt, decrypt, decrypt_with_round_keys
from hbea.tables import PC1_LEFT, PC1_RIGHT, PC2, KEY_ROTATIONS, permute
from hbea.utils import InvalidInputError, hex_to_bits, bits_to_hex

ZERO, ONES = "0" * 64, "f" * 64
BASE = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
FLIP = BASE[:-1] + "e"

# (test id, master key, plaintext)
CASES = [("TC-01", ZERO, ZERO), ("TC-02", ONES, ONES), ("TC-03", BASE, BASE),
         ("TC-04", BASE, FLIP), ("TC-05", FLIP, BASE)]


def des_round_keys(key_hex):
    """Genuine DES key schedule (test helper only, not part of HBEA)."""
    key = hex_to_bits(key_hex)
    c, d = permute(key, PC1_LEFT), permute(key, PC1_RIGHT)
    out = []
    for r in KEY_ROTATIONS:
        c, d = c[r:] + c[:r], d[r:] + d[:r]
        out.append(bits_to_hex(permute(c + d, PC2)))
    return out


def test_des_vector_decrypts_back():
    keys = des_round_keys("133457799bbcdff1")
    r = decrypt_with_round_keys("85e813540f0ab405" * 4, keys)
    assert r["plaintext"] == "0123456789abcdef" * 4


@pytest.mark.parametrize("tc,key,pt", CASES)
def test_round_trip(tc, key, pt):
    ct = encrypt(pt, key)["ciphertext"]
    assert decrypt(ct, key)["plaintext"] == pt, f"{tc}: DECRYPTION failed"


def test_random_round_trips():
    rng = random.Random(1)
    for _ in range(100):
        key, pt = f"{rng.getrandbits(256):064x}", f"{rng.getrandbits(256):064x}"
        assert decrypt(encrypt(pt, key)["ciphertext"], key)["plaintext"] == pt


def test_round_keys_are_applied_in_reverse():
    r = decrypt(encrypt(BASE, BASE)["ciphertext"], BASE)
    used = [s["round_key"] for s in r["pair_traces"][0]["rounds"]]
    assert used == r["round_keys"][::-1]


def test_wrong_key_does_not_recover_plaintext():
    ct = encrypt(BASE, BASE)["ciphertext"]
    assert decrypt(ct, FLIP)["plaintext"] != BASE


def test_invalid_inputs_rejected():
    with pytest.raises(InvalidInputError, match="ciphertext"):
        decrypt("abcd", BASE)
    with pytest.raises(InvalidInputError):
        decrypt("z" * 64, BASE)
    with pytest.raises(InvalidInputError):
        decrypt(BASE, "00")


# ---------- documented weaknesses (evidence for Part 2) ----------
def test_tampered_ciphertext_is_accepted_silently():
    ct = encrypt(BASE, BASE)["ciphertext"]
    bad = ct[:-1] + f"{int(ct[-1], 16) ^ 1:x}"
    out = decrypt(bad, BASE)["plaintext"]      # no error: no authentication
    assert out != BASE and out[:48] == BASE[:48]


@pytest.mark.parametrize("key", [ZERO, ONES])
def test_weak_keys_encrypting_twice_returns_plaintext(key):
    once = encrypt(BASE, key)["ciphertext"]
    assert encrypt(once, key)["ciphertext"] == BASE