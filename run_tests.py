"""HBEA functional test harness (project doc, Part 2, section 1).

Run from the project root:   python run_tests.py
Prints a summary and writes every intermediate value to results/test_report.txt
"""
import sys
from pathlib import Path

from hbea.cipher import encrypt, decrypt
from hbea.keyschedule import key_schedule
from hbea.utils import InvalidInputError

ZERO, ONES = "0" * 64, "f" * 64
BASE = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
FLIP = BASE[:-1] + "e"

# (test id, key identifier, master key, plaintext)
CASES = [
    ("TC-01", "K-ZERO", ZERO, ZERO),
    ("TC-02", "K-ONES", ONES, ONES),
    ("TC-03", "K-INC", BASE, BASE),
    ("TC-04", "K-INC", BASE, FLIP),
    ("TC-05", "K-INC-FLIP", FLIP, BASE),
]

# (description, plaintext, key): every one of these must be rejected
INVALID = [
    ("plaintext too short", "abcd", BASE),
    ("plaintext too long", BASE + "00", BASE),
    ("non-hex plaintext", "g" + BASE[1:], BASE),
    ("key too short", BASE, "abcd"),
    ("non-hex key", BASE, "z" * 64),
]


def log_rounds(out, title, result):
    out.append(f"\n-- {title} --")
    for t in result["ip_trace"]:
        out.append(f"IP pair {t['pair']}: {t['input']} -> {t['output']}")
    for pair in result["pair_traces"]:
        out.append(f"\nPair {pair['pair']}: start L={pair['l0']} R={pair['r0']}")
        for step in pair["rounds"]:
            f = step["f_trace"]
            out.append(
                f"  R{step['round']:02d} L_in={step['left_in']} R_in={step['right_in']} "
                f"K={step['round_key']} E={f['expanded']} XOR={f['xor']} "
                f"S={f['sbox_output']} P={step['f_output']} "
                f"L_out={step['left_out']} R_out={step['right_out']}")
    for t in result["fp_trace"]:
        out.append(f"IP^-1 pair {t['pair']}: {t['input']} -> {t['output']}")


def run_case(test_id, key_id, key, plaintext, out):
    row = {"id": test_id, "ciphertext": None, "decrypted": None,
           "encrypt": "FAIL", "decrypt": "NOT RUN"}
    out.append(f"\n{'=' * 70}\n{test_id}  key id: {key_id}\n{'=' * 70}")
    out.append(f"master key: {key}\nplaintext : {plaintext}")

    try:
        enc = encrypt(plaintext, key)
        out.append("M-Seg1..8 : " + " ".join(enc["segments"]))
        out.append("\n-- Key schedule --")
        for k in key_schedule(key):
            out.append(
                f"  K{k['round']:02d} segs=({k['key_seg_a']},{k['key_seg_b']}) "
                f"Ea={k['expanded_a']} Eb={k['expanded_b']} XOR={k['xor']} "
                f"S={k['key_seg_prime']} roundkey={k['round_key']}")
        log_rounds(out, "Encryption", enc)
        row["ciphertext"] = enc["ciphertext"]
        row["encrypt"] = "PASS"          # completed; no official reference value
    except Exception as exc:             # record the failure and carry on
        out.append(f"ENCRYPTION FAILED: {exc!r}")
        return row

    try:
        dec = decrypt(row["ciphertext"], key)
        log_rounds(out, "Decryption", dec)
        row["decrypted"] = dec["plaintext"]
        # compare decoded bytes, not display text
        same = bytes.fromhex(dec["plaintext"]) == bytes.fromhex(plaintext)
        row["decrypt"] = "PASS" if same else "FAIL"
    except Exception as exc:
        out.append(f"DECRYPTION FAILED: {exc!r}")
        row["decrypt"] = "FAIL"

    out.append(f"\nciphertext: {row['ciphertext']}\ndecrypted : {row['decrypted']}")
    out.append(f"encryption: {row['encrypt']}   decryption: {row['decrypt']}")
    return row


def bits_changed(a, b):
    return bin(int(a, 16) ^ int(b, 16)).count("1")


def main():
    out, summary, results = ["HBEA functional test report"], [], {}

    for case in CASES:
        row = run_case(*case, out)
        results[row["id"]] = row
        summary.append(f"{row['id']}  encryption: {row['encrypt']}  "
                       f"decryption: {row['decrypt']}\n  ciphertext: {row['ciphertext']}")

    summary.append("\nInvalid input tests")
    invalid_ok = True
    for name, pt, key in INVALID:
        try:
            encrypt(pt, key)
            status, message, invalid_ok = "FAIL", "input was accepted", False
        except InvalidInputError as exc:
            status, message = "PASS", str(exc)
        summary.append(f"  {status}  {name}: {message}")

    summary.append("\nSingle-bit change comparisons (out of 256 ciphertext bits)")
    for other, label in (("TC-04", "plaintext"), ("TC-05", "key")):
        a, b = results["TC-03"]["ciphertext"], results[other]["ciphertext"]
        if a and b:
            summary.append(f"  TC-03 vs {other} ({label} bit): {bits_changed(a, b)} bits changed")

    all_ok = invalid_ok and all(
        r["encrypt"] == "PASS" and r["decrypt"] == "PASS" for r in results.values())
    summary.append(f"\nOVERALL: {'PASS' if all_ok else 'FAIL'}")

    Path("results").mkdir(exist_ok=True)
    Path("results/test_report.txt").write_text(
        "\n".join(out + ["", "SUMMARY"] + summary) + "\n", encoding="utf-8")
    print("\n".join(summary))
    print("\nFull details: results/test_report.txt")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())