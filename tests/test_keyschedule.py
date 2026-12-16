import pytest
from hbea.keyschedule import (round_keys, key_schedule, segment_pair_for_round,
                              NUM_ROUNDS)
from hbea.tables import E, permute, sbox_lookup
from hbea.utils import InvalidInputError, hex_to_bits, bits_to_hex, split_segments

TC01 = "0" * 64
TC02 = "F" * 64
TC03 = "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F"
TC05 = "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1E"


# ---------- basic shape ----------
def test_sixteen_round_keys_of_48_bits():
    rk = round_keys(TC03)
    assert NUM_ROUNDS == 16 and len(rk) == 16
    assert all(len(k) == 12 for k in rk)            # 12 hex chars = 48 bits


def test_segment_pairs_follow_assumption_A5():
    pairs = [segment_pair_for_round(r) for r in range(1, 17)]
    assert pairs[:8] == [(0, 1), (1, 2), (2, 3), (3, 4), (4, 5), (5, 6), (6, 7), (7, 0)]
    assert pairs[8:] == [(0, 3), (1, 4), (2, 5), (3, 6), (4, 7), (5, 0), (6, 1), (7, 2)]
    assert len({frozenset(p) for p in pairs}) == 16          # all different pairs
    for seg in range(8):                                     # each segment used 4 times
        assert sum(seg in p for p in pairs) == 4


def test_round_out_of_range_rejected():
    with pytest.raises(ValueError):
        segment_pair_for_round(0)
    with pytest.raises(ValueError):
        segment_pair_for_round(17)


def test_deterministic_and_input_validated():
    assert round_keys(TC03) == round_keys(TC03.lower())
    with pytest.raises(InvalidInputError):
        round_keys("abcd")
    with pytest.raises(InvalidInputError):
        round_keys("G" * 64)


def test_trace_contains_all_intermediate_values():
    t = key_schedule(TC03)[0]
    assert t["round"] == 1 and t["key_seg_a"] == 1 and t["key_seg_b"] == 2
    for field in ("expanded_a", "expanded_b", "xor", "key_seg_prime", "round_key"):
        assert field in t


# ---------- correctness of the Figure-1 pipeline ----------
def test_pipeline_matches_independent_computation():
    # E is just bit selection, so E(a) xor E(b) == E(a xor b). Compute round 1 that way.
    segs = split_segments(TC03)
    x = int(segs[0], 16) ^ int(segs[1], 16)
    xb = permute(f"{x:032b}", E)
    s = "".join(sbox_lookup(i, xb[6 * i:6 * i + 6]) for i in range(8))
    expected = bits_to_hex(permute(s, E))
    assert round_keys(TC03)[0] == expected


def test_regression_values_for_tc03():
    rk = round_keys(TC03)
    assert rk[0] == "70d500152a0d" and rk[1] == "8596f7f5d6aa"
    assert set(rk) == {"70d500152a0d", "8596f7f5d6aa", "ff2babda285f", "a540596055f2"}


# ---------- documented properties / weaknesses (evidence for Part 2) ----------
def test_round_key_bits_repeat_where_E_repeats_bits():
    # A "48-bit" round key is E(32 bits): 16 bits are copies, so only 32 bits of information.
    for k in round_keys(TC03):
        bits = hex_to_bits(k)
        for src in range(1, 33):
            pos = [i for i, s in enumerate(E) if s == src]
            assert len({bits[i] for i in pos}) == 1


def test_round_key_depends_only_on_xor_of_the_two_segments():
    # Same change applied to BOTH segments of a pair leaves that round key unchanged.
    segs = split_segments(TC03)
    delta = 0xDEADBEEF
    segs[0] = f"{int(segs[0], 16) ^ delta:08x}"
    segs[1] = f"{int(segs[1], 16) ^ delta:08x}"
    changed = round_keys("".join(segs))
    original = round_keys(TC03)
    assert changed[0] == original[0]       # round 1 uses segments 1 and 2 -> unchanged
    assert changed[1] != original[1]       # round 2 uses segments 2 and 3 -> changed


def test_degenerate_keys_give_identical_round_keys():
    # All-zero and all-ones master keys (TC-01, TC-02): every segment equal -> every
    # XOR is 0 -> all 16 round keys identical, and identical between TC-01 and TC-02.
    assert len(set(round_keys(TC01))) == 1
    assert round_keys(TC01) == round_keys(TC02)


def test_repeated_round_keys_for_incremental_pattern_key():
    # TC-03 (incremental pattern) yields only 4 different round keys out of 16.
    assert len(set(round_keys(TC03))) == 4


def test_one_key_bit_change_affects_only_four_round_keys():
    # TC-03 vs TC-05 differ in the last bit of Key-Seg8, which is used in rounds 7, 8, 13, 16.
    a, b = round_keys(TC03), round_keys(TC05)
    assert [i + 1 for i in range(16) if a[i] != b[i]] == [7, 8, 13, 16]