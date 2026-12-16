"""Toy Grover key search (project doc, Part 2, section 3).

This is a SCALED DEMONSTRATION on a k-bit toy key. It does not attack HBEA.
Run:  python grover_demo.py
"""
import math
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from qiskit import QuantumCircuit
from qiskit.quantum_info import Statevector

K = 4              # toy key length in bits
SECRET = "1011"    # the marked key
SHOTS = 1024
SEED = 1


def flip_all_ones(qc):
    """Flip the sign of the |11...1> state (multi-controlled Z)."""
    last = qc.num_qubits - 1
    qc.h(last)
    qc.mcx(list(range(last)), last)
    qc.h(last)


def oracle(secret):
    """Flip the sign of the secret key's state only."""
    qc = QuantumCircuit(len(secret))
    zeros = [i for i, bit in enumerate(reversed(secret)) if bit == "0"]  # qubit 0 = rightmost bit
    if zeros:
        qc.x(zeros)
    flip_all_ones(qc)
    if zeros:
        qc.x(zeros)
    return qc


def diffusion(k):
    """Reflect the amplitudes about their average."""
    qc = QuantumCircuit(k)
    qc.h(range(k))
    qc.x(range(k))
    flip_all_ones(qc)
    qc.x(range(k))
    qc.h(range(k))
    return qc


def grover(secret, iterations):
    k = len(secret)
    qc = QuantumCircuit(k)
    qc.h(range(k))                       # equal superposition of all 2^k keys
    for _ in range(iterations):
        qc.compose(oracle(secret), inplace=True)
        qc.compose(diffusion(k), inplace=True)
    return qc


def main():
    n = 2 ** K
    best = math.floor(math.pi / 4 * math.sqrt(n))

    print(f"Toy key space: {n} keys, marked key: {SECRET}")
    print("\nIterations -> probability of measuring the marked key")
    for i in range(best + 3):
        p = Statevector(grover(SECRET, i)).probabilities_dict().get(SECRET, 0)
        print(f"  {i}: {p:.3f}")

    state = Statevector(grover(SECRET, best))
    state.seed(SEED)
    counts = {str(key): int(v) for key, v in state.sample_counts(SHOTS).items()}
    print(f"\n{best} iterations, {SHOTS} shots: marked key seen {counts.get(SECRET, 0)} times")

    print(f"Classical search: {(n + 1) / 2} guesses on average, {n} at worst")
    for bits in (256, 224):
        estimate = math.pi / 4 * 2 ** (bits / 2)
        print(f"{bits}-bit key: about {estimate:.2e} Grover iterations")

    labels = [f"{i:0{K}b}" for i in range(n)]
    plt.figure(figsize=(9, 4))
    plt.bar(labels, [counts.get(label, 0) for label in labels])
    plt.xticks(rotation=90)
    plt.xlabel("measured key")
    plt.ylabel("count")
    plt.title(f"Grover search, k={K}, {best} iterations")
    plt.tight_layout()
    Path("results").mkdir(exist_ok=True)
    plt.savefig("results/grover_histogram.png", dpi=150)
    print("\nHistogram saved to results/grover_histogram.png")


if __name__ == "__main__":
    main()