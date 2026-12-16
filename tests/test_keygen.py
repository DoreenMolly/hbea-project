import hashlib
import pytest
from hbea.keygen import sha256_digest_hex, derive_key_segments, generate_key
from hbea.utils import InvalidInputError

ABC_DIGEST = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_sha256_known_vector_abc():
    # "abc" is the standard NIST test input; its digest is published.
    assert sha256_digest_hex("abc") == ABC_DIGEST


def test_empty_identity_is_rejected():
    with pytest.raises(ValueError):
        sha256_digest_hex("")


def test_digest_is_64_hex_chars():
    d = sha256_digest_hex("HBEA-COURSE-TEST-ID")
    assert len(d) == 64
    int(d, 16)  # raises if any character is not hex


def test_same_input_same_key():
    assert sha256_digest_hex("x") == sha256_digest_hex("x")


def test_different_input_different_key():
    assert sha256_digest_hex("x") != sha256_digest_hex("y")


def test_utf8_encoding_is_used():
    s = "caf\u00e9"
    assert sha256_digest_hex(s) == hashlib.sha256(s.encode("utf-8")).hexdigest()


def test_segments_for_abc():
    segs = derive_key_segments(ABC_DIGEST)
    assert segs == ["ba7816bf", "8f01cfea", "414140de", "5dae2223",
                    "b00361a3", "96177a9c", "b410ff61", "f20015ad"]


def test_segments_rejoin_to_master():
    master, segs = generate_key("HBEA-COURSE-TEST-ID")
    assert len(segs) == 8 and all(len(s) == 8 for s in segs)
    assert "".join(segs) == master


def test_bad_master_key_rejected():
    with pytest.raises(InvalidInputError):
        derive_key_segments("abcd")