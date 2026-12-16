import pytest
from hbea.round_function import round_function, f
from hbea.tables import SBOXES, sbox_lookup
from hbea.utils import InvalidInputError

# Classic DES worked example, round 1 (L0=cc00ccff, R0=f0aaf0aa, K1=1b02effc7072)
R0 = "f0aaf0aa"
K1 = "1b02effc7072"


def test_stage_by_stage_against_des_worked_example():
    t = round_function(R0, K1)
    assert t["expanded"] == "7a15557a1555"        # E(R0)
    assert t["xor"] == "6117ba866527"             # E(R0) XOR K1
    assert t["sbox_output"] == "5c82b597"         # S-box layer
    assert t["output"] == "234aa9bb"              # P(...) = f(R0, K1)


def test_six_bit_groups_feed_sboxes_in_order():
    t = round_function(R0, K1)
    assert t["sbox_groups"] == ["011000", "010001", "011110", "111010",
                                "100001", "100110", "010100", "100111"]
    assert t["sbox_output_bits"] == ["0101", "1100", "1000", "0010",
                                     "1011", "0101", "1001", "0111"]


def test_f_returns_only_output():
    assert f(R0, K1) == "234aa9bb"


def test_output_is_32_bits():
    assert len(f("00000000", "000000000000")) == 8
    assert len(f("ffffffff", "ffffffffffff")) == 8


def test_different_round_key_changes_output():
    assert f(R0, K1) != f(R0, "1b02effc7073")


def test_uppercase_input_accepted():
    assert f("F0AAF0AA", "1B02EFFC7072") == "234aa9bb"


def test_bad_inputs_rejected():
    with pytest.raises(InvalidInputError):
        f("f0aaf0", K1)                 # R too short
    with pytest.raises(InvalidInputError):
        f(R0, "1b02effc70")             # key too short
    with pytest.raises(InvalidInputError):
        f("g0aaf0aa", K1)               # non-hex


def test_sboxes_lose_information_so_F_cannot_simply_be_inverted():
    # 64 possible 6-bit inputs but only 16 possible 4-bit outputs per S-box:
    outputs = {sbox_lookup(0, f"{i:06b}") for i in range(64)}
    assert len(outputs) == 16


def test_F_is_not_injective_concrete_collision():
    # Found by random search (seed 1) under key K1: two different inputs, same output.
    # So F alone cannot be inverted -- this is why HBEA needs a Feistel structure.
    assert "a995bfa8" != "a995a2e8"
    assert f("a995bfa8", K1) == f("a995a2e8", K1) == "245cbfc4"