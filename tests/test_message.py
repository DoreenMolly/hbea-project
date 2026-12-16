import pytest
from hbea.message import (process_message, initial_permutation,
                          final_permutation)
from hbea.utils import InvalidInputError

TC01 = "0" * 64
TC02 = "F" * 64
TC03 = "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F"


def test_segments_are_eight_32bit_pieces_in_order():
    r = process_message(TC03)
    assert r["segments"][0] == "00010203" and r["segments"][7] == "1c1d1e1f"
    assert "".join(r["segments"]) == TC03.lower()


def test_known_des_ip_example():
    # Classic DES worked example: IP(0123456789ABCDEF) -> L0=cc00ccff, R0=f0aaf0aa
    segs = ["01234567", "89abcdef"] + ["00000000"] * 6
    out, trace = initial_permutation(segs)
    assert out[0] == "cc00ccff" and out[1] == "f0aaf0aa"
    assert trace[0]["input"] == "0123456789abcdef"
    assert trace[0]["output"] == "cc00ccfff0aaf0aa"


def test_all_zeros_and_all_ones_are_fixed_points():
    assert process_message(TC01)["permuted_segments"] == ["0" * 8] * 8
    assert process_message(TC02)["permuted_segments"] == ["f" * 8] * 8


def test_final_permutation_undoes_initial_permutation():
    for pt in (TC01, TC02, TC03):
        r = process_message(pt)
        back, _ = final_permutation(r["permuted_segments"])
        assert back == r["segments"]


def test_trace_has_four_pairs_of_64_bits():
    r = process_message(TC03)
    assert [t["pair"] for t in r["ip_trace"]] == [1, 2, 3, 4]
    assert all(len(t["input"]) == 16 and len(t["output"]) == 16 for t in r["ip_trace"])


def test_assumption_a1_pairs_are_independent():
    # Characterisation test: changing a bit in M-Seg1 only affects pair 1.
    a = process_message(TC03)["permuted_segments"]
    b = process_message(TC03[:-1] + "E")["permuted_segments"]   # last nibble only
    c = process_message("1" + TC03[1:])["permuted_segments"]    # first nibble
    assert a[:6] == b[:6] and a[6:] != b[6:]
    assert a[2:] == c[2:] and a[:2] != c[:2]


def test_invalid_plaintext_rejected():
    with pytest.raises(InvalidInputError):
        process_message("ABCD")
    with pytest.raises(InvalidInputError):
        process_message("Z" * 64)