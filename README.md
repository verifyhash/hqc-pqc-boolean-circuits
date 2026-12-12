# NIST HQC Post-Quantum KEM Zero-NOT Boolean Circuits (`GF(2^8)` Reed–Solomon & Duplicated `RM(1, 7)` Hadamard Decoders — 17 Circuits)

Seventeen verified, zero-NOT, zero-dead-gate straight-line Boolean circuits over `{AND, XOR, XNOR}` implementing the core cryptographic building blocks of **HQC (Hamming Quasi-Cyclic)** — NIST's March 2025 Post-Quantum KEM standardization selection (Melchor et al., `pqc-hqc.org`) — across all three security levels (**HQC-128**, **HQC-192**, and **HQC-256**), tailored for threshold/MPC decapsulation, side-channel Boolean masking, and garbled-circuit evaluation:

- **Outer Reed–Solomon `GF(2^8) / (x^8 + x^4 + x^3 + x^2 + 1 = 0x11D)` Primitives (10 circuits, 8 exhaustively verified):**
  - `hqc_gf256_mul` (`16 -> 8`): **`24` AND, `AD = 1`** (`177` gates, `GD = 8`) — exhaustively proven over all `65,536` inputs.
  - `hqc_gf256_mac` (`24 -> 8`, Horner step `a*b + c`): **`24` AND, `AD = 1`**.
  - `hqc_gf256_inv` (`8 -> 8`, `0 -> 0`): **`32` AND** (`min_and`, `AD = 7`) and **`33` AND, `AD = 4`** (`min_ad`, `GD = 22`) — exhaustively proven over all `256` inputs.
  - `hqc_gf256_div` (`16 -> 8`, Berlekamp–Massey / Forney `a * b^-1`): **`56` AND** (`min_and`) and **`57` AND, `AD = 5`** (`min_ad`) — exhaustively proven over all `65,536` inputs.
  - `hqc_gf256_pow3` / `hqc_gf256_pow5`: **`24` AND, `AD = 1`**; `hqc_gf256_iszero` (Chien root test): **`7` AND, `AD = 3`**; `hqc_rs_estrin_eval4` (4-term parallel Estrin evaluation): **`72` AND, `AD = 2`**.
- **Inner Duplicated Reed–Muller `RM(1, 7)` Constant-Time Fast Hadamard Transform (FHT) Decoders (7 circuits):**
  - `hqc_rm128_encode` (`8 -> 128`, `[128, 8, 64]`): **`0` AND, `AD = 0`**, `192` XOR gates (`GD = 7`) — exhaustively proven over all `256` bytes.
  - `hqc_rm128_decode_m1` (`128 -> 8`, single `RM(1, 7)`): **`7,076` AND** (`min_and`) / **`14,564` AND, `AD = 48`** (`min_ad`).
  - `hqc_rm128_decode_m3` (**NIST HQC-128** `[384, 8, 192]`, `384 -> 8`): **`8,674` AND** (`min_and`) / **`19,195` AND, `AD = 51`** (`min_ad`, `GD = 111`).
  - `hqc_rm128_decode_m5` (**NIST HQC-192 / HQC-256** `[640, 8, 320]`, `640 -> 8`): **`10,464` AND** (`min_and`) / **`23,560` AND, `AD = 59`** (`min_ad`, `GD = 128`).

## Complete Circuit Table (`0` NOT, `0` dead gates)

All metrics below are computed directly from `circuits/index.json`:

| Circuit | I/O Bits | `#AND` | `AD` | Total Gates | `GD` | Verification |
| --- | :---: | ---: | ---: | ---: | ---: | --- |
| `hqc_gf256_mul` | `16 -> 8` | **`24`** | **`1`** | `177` | `8` | EXHAUSTIVE 2^16 (65,536/65,536) |
| `hqc_gf256_mac` | `24 -> 8` | **`24`** | **`1`** | `185` | `9` | 4,096 exact vecs (+ algebraic mul+XOR) |
| `hqc_gf256_inv_min_and` | `8 -> 8` | **`32`** | **`7`** | `143` | `31` | EXHAUSTIVE 2^8 (256/256) |
| `hqc_gf256_inv_min_ad` | `8 -> 8` | **`33`** | **`4`** | `149` | `22` | EXHAUSTIVE 2^8 (256/256) |
| `hqc_gf256_div_min_and` | `16 -> 8` | **`56`** | **`8`** | `318` | `39` | EXHAUSTIVE 2^16 (65,536/65,536) |
| `hqc_gf256_div_min_ad` | `16 -> 8` | **`57`** | **`5`** | `324` | `30` | EXHAUSTIVE 2^16 (65,536/65,536) |
| `hqc_gf256_pow3` | `8 -> 8` | **`24`** | **`1`** | `180` | `10` | EXHAUSTIVE 2^8 (256/256) |
| `hqc_gf256_pow5` | `8 -> 8` | **`24`** | **`1`** | `183` | `11` | EXHAUSTIVE 2^8 (256/256) |
| `hqc_gf256_iszero` | `8 -> 1` | **`7`** | **`3`** | `15` | `4` | EXHAUSTIVE 2^8 (256/256) |
| `hqc_rs_estrin_eval4` | `40 -> 8` | **`72`** | **`2`** | `510` | `18` | 4,096 exact vecs |
| `hqc_rm128_encode` | `8 -> 128` | **`0`** | **`0`** | `192` | `7` | EXHAUSTIVE 2^8 (256/256) |
| `hqc_rm128_decode_m1_min_and` | `128 -> 8` | **`7,076`** | **`63`** | `31,356` | `183` | 512 exact RM(1,7) vecs (noisy + ties + random) |
| `hqc_rm128_decode_m1_min_ad` | `128 -> 8` | **`14,564`** | **`48`** | `36,113` | `104` | 512 exact RM(1,7) vecs (noisy + ties + random) |
| `hqc_rm128_decode_m3_min_and` | `384 -> 8` | **`8,674`** | **`71`** | `38,647` | `211` | 512 exact HQC-128 vecs (noisy + ties + random) |
| `hqc_rm128_decode_m3_min_ad` | `384 -> 8` | **`19,195`** | **`51`** | `46,454` | `111` | 512 exact HQC-128 vecs (noisy + ties + random) |
| `hqc_rm128_decode_m5_min_and` | `640 -> 8` | **`10,464`** | **`79`** | `46,386` | `237` | 512 exact HQC-192/256 vecs (noisy + ties + random) |
| `hqc_rm128_decode_m5_min_ad` | `640 -> 8` | **`23,560`** | **`59`** | `56,415` | `128` | 512 exact HQC-192/256 vecs (noisy + ties + random) |

> **HQC specification conventions:** All `GF(2^8)` elements use LSB-first polynomial basis modulo `0x11D = x^8 + x^4 + x^3 + x^2 + 1` (`0^-1 = 0`). `RM(1, 7)` encodes `msg in 0..255` as `c[j] = msg[7] ^ parity((msg & 0x7F) & j)` for `j in 0..127`. The duplicated `RM(1, 7)` decoders sum `m in {1, 3, 5}` lane copies (`w[j] in 0..m`), apply the 7-stage Walsh–Hadamard transform `T = WHT(w)` with `T[0] -= 64*m` (halving bit-widths by factoring out `-2` from `m - 2*w[j]`), and select `k* = argmax_{k in 0..127} |T[k]|` via a 7-level balanced binary tournament tree matching strict-`>` tie-breaking in favor of smaller `k` (matching the HQC reference implementation's `find_peaks`), emitting `msg = ((T[k*] > 0) << 7) | k*`.

## Constructions and Attribution

> **Scope and attribution note:** Protected and threshold HQC decapsulation/decoding have been studied in recent side-channel masking and MPC literature — notably Goy, Spyropoulos, Aragon, Gaborit, Pacalet, Perion, Sauvage, and Vigilant (IACR ePrint 2025/1344, fully masked HQC including decoder), Buschkowski, Höher, and Güneysu (IACR ePrint 2026/2509, masked hardware HQC with masked decoder), and Giorgi, Laguillaumie, Ottow, and Vergnaud (IACR ePrint 2026/946, constant-round MPC protocols for distributed Reed–Muller and Reed–Solomon decoding in threshold HQC). Those works operate at the algorithmic, hardware-masking, or protocol level and do not publish standalone gate-level Boolean circuit netlists with explicit AND counts and AND-depths; this archive complements them by providing verified zero-NOT `{AND, XOR, XNOR}` straight-line Boolean circuits for HQC's `GF(2^8)/0x11D` arithmetic and duplicated `RM(1, 7)` soft-decision FHT decoders (`m = 1, 3, 5`). The constructions instantiate established algebraic techniques: **`24`-AND `AD = 1` bilinear multiplication via Chinese Remainder Theorem over `GF(2^2)[y]`** (in the bilinear-complexity lineage of Bărbulescu, Detrey, Estibals, and Zimmermann, ePrint 2012/110; saving `3` ANDs per multiply over 3-level Karatsuba's `27` ANDs, or `9` ANDs on Estrin-4), exact `GF(2^8)/0x11D <-> GF(2^8)/0x11B` field isomorphism (`g = 0x05`) wrapping `32`-AND and `33`-AND `AD = 4` tower-field inversion (Boyar & Peralta 2010/2012), parallel Estrin polynomial evaluation (`AD = 2`), constant-time lane-popcount Fast Walsh–Hadamard Transform with exact growing signed bit-widths, and ripple-carry / Sklansky (1960) parallel-prefix adders. No claim of global gate-count or depth optimality is made.

## Verification

```bash
python3 verify_hqc.py
sha256sum -c SHA256SUMS
```

## References

- C. Aguilar Melchor, N. Aragon, S. Bettaieb, L. Bidoux, O. Blazy, J.-C. Deneuville, P. Gaborit, E. Persichetti, G. Zémor, and J. Bos, *HQC (Hamming Quasi-Cyclic) — NIST PQC Standardization Submission*, [https://pqc-hqc.org/](https://pqc-hqc.org/), selected by NIST March 2025.
- G. Goy, M. Spyropoulos, N. Aragon, P. Gaborit, R. Pacalet, F. Perion, L. Sauvage, and D. Vigilant, *Side-Channel Sensitivity Analysis on HQC: Towards a Fully Masked Implementation*, IACR ePrint 2025/1344 (2025).
- F. Buschkowski, N. Höher, and T. Güneysu, *Sparse Secrets, Dense Problems: Efficiently Masking HQC in Hardware*, IACR ePrint 2026/2509 (2026).
- P. Giorgi, F. Laguillaumie, L. Ottow, and D. Vergnaud, *Constant-Round Secure Distributed Decoding and HQC Threshold Decryption*, IACR ePrint 2026/946 (2026).
- R. Bărbulescu, J. Detrey, N. Estibals, and P. Zimmermann, *Finding Optimal Formulae for Bilinear Maps*, IACR ePrint 2012/110 (2012).
- J. Boyar and R. Peralta, *A New Combinational Logic Minimization Technique with Applications to Cryptology*, SEA 2010; *A Small Depth-16 Circuit for the AES S-Box*, IFIP SEC 2012.
- A. Karatsuba and Y. Ofman (1962); G. Estrin (1960); J. Sklansky (1960).
- N. P. Smart et al., *Bristol Fashion MPC Circuits*; D. Demmler et al., *ABY*, ACM CCS 2015.

## License

MIT License — see [LICENSE](LICENSE).
