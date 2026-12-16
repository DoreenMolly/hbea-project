import pytest
from hbea.utils import (InvalidInputError, validate_block_hex, hex_to_bytes,
                        split_segments, hex_to_bits, bits_to_hex)

TC03 = "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F"


def test_valid_block_accepted_and_lowercased():
    assert validate_block_hex(TC03) == TC03.lower()


def test_wrong_length_rejected():
    with pytest.raises(InvalidInputError):
        validate_block_hex("ABCD")                 # too short
    with pytest.raises(InvalidInputError):
        validate_block_hex(TC03 + "00")            # too long


def test_non_hex_character_rejected():
    with pytest.raises(InvalidInputError):
        validate_block_hex("G" + TC03[1:])


def test_bytes_length_is_32():
    assert len(hex_to_bytes(TC03)) == 32           # 256 bits


def test_split_segments_order_and_size():
    segs = split_segments(TC03)
    assert len(segs) == 8
    assert all(len(s) == 8 for s in segs)
    assert segs[0] == "00010203" and segs[7] == "1c1d1e1f"
    assert "".join(segs) == TC03.lower()           # nothing lost, order preserved


def test_bits_roundtrip_keeps_leading_zeros():
    assert hex_to_bits("0a") == "00001010"
    assert bits_to_hex(hex_to_bits(TC03)) == TC03.lower()