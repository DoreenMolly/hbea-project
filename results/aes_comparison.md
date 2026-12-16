# HBEA compared with AES-256

| Aspect | AES-256 | HBEA (our implementation) |
|---|---|---|
| Standardisation | NIST FIPS 197 | None; educational design |
| Structure | Substitution-permutation network | Feistel network on four 64-bit pairs (assumption A1) |
| Block size | 128 bits | 256 bits, processed as four independent 64-bit pairs |
| Key size | 256 bits | 256 bits |
| Effective key strength | No practical attack known on the full cipher | At most 224 bits, because equivalent keys exist |
| Rounds | 14 | 16 (assumption A4) |
| Non-linear layer | One 8-bit to 8-bit S-box | Eight 6-bit to 4-bit DES S-boxes |
| Diffusion | ShiftRows and MixColumns spread changes across the block | P permutation; changes never cross between pairs |
| Key schedule | Key expansion to 15 round keys of 128 bits | 16 round keys of 48 bits (A3, A5); repeats and weak keys |
| Decryption | Inverse transformations | Same rounds, round keys reversed |
| Modes and authentication | Used with NIST modes; GCM adds authentication | No mode, no authentication |
| Quantum (Grover) key search | About 2^128 iterations | At most about 2^112 iterations |

## Conclusion
HBEA is not a substitute for AES-256. Its larger nominal block does not make
it stronger: the four pairs never mix, so it behaves like a 64-bit block
cipher applied four times. Its key schedule also reduces the effective key
space. It should not be used to protect real data.

## Reference
NIST FIPS 197, Advanced Encryption Standard (AES), 2001, updated 9 May 2023.
https://doi.org/10.6028/NIST.FIPS.197-upd1