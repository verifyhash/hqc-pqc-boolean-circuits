#!/usr/bin/env python3
"""
Standalone zero-dependency verifier for NIST HQC (Hamming Quasi-Cyclic, March 2025
NIST PQC KEM standard) zero-NOT {AND, XOR, XNOR} Boolean circuits:
  - Outer Reed-Solomon GF(2^8) / (0x11D = x^8 + x^4 + x^3 + x^2 + 1) arithmetic
  - Inner Reed-Muller RM(1, 7) [128, 8, 64] encoder and constant-time Fast Hadamard
    Transform (FHT) decoders for m=1, m=3 (HQC-128), and m=5 (HQC-192 / HQC-256).

Checks on all 17 circuits in circuits/index.json:
  1. Strict SLP syntax, basis restricted to {AND, XOR, XNOR} (0 NOT gates),
     topological acyclicity, and 0 dead gates.
  2. Exact parity of AND/XOR/XNOR/total gates, gate depth, and AND-depth against
     both circuits/index.json and the filename metric tags.
  3. Exhaustive verification over ALL 2^8 = 256 or ALL 2^16 = 65,536 inputs for
     all 8 small GF(2^8) & RM-encode primitives, plus structured + heavy-noise +
     tie-breaking + random exact verification for MAC, Estrin-4, and RM(1,7) m=1/3/5
     decoders, plus exact min_and === min_ad parity.
  4. Negative control: flipping the final gate in every circuit triggers failure.
"""
import json
import os
import random
import re
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
ALLOWED_OPS = {"AND", "XOR", "XNOR"}
TAG_RE = re.compile(r"_a(\d+)_ad(\d+)_g(\d+)_gd(\d+)\.slp$")
HQC_POLY = 0x11D


def gf_mul(a, b):
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= HQC_POLY & 0xFF
        b >>= 1
    return r


def gf_pow(a, e):
    r = 1
    while e:
        if e & 1:
            r = gf_mul(r, a)
        a = gf_mul(a, a)
        e >>= 1
    return r


def gf_inv(a):
    return 0 if a == 0 else gf_pow(a, 254)


def ref_rm128_encode(msg):
    b7 = (msg >> 7) & 1
    k = msg & 0x7F
    cw = 0
    for j in range(128):
        cw |= (b7 ^ (bin(k & j).count("1") & 1)) << j
    return cw


def ref_rm128_decode(rx_int, m):
    H = [sum((rx_int >> (c * 128 + j)) & 1 for c in range(m)) for j in range(128)]
    step = 1
    while step < 128:
        for i in range(0, 128, 2 * step):
            for j in range(step):
                a, b = H[i + j], H[i + j + step]
                H[i + j] = a + b
                H[i + j + step] = a - b
        step <<= 1
    H[0] -= 64 * m
    best_k, best_abs, best_pos = 0, abs(H[0]), (1 if H[0] > 0 else 0)
    for k in range(1, 128):
        av = abs(H[k])
        if av > best_abs:
            best_abs, best_k, best_pos = av, k, (1 if H[k] > 0 else 0)
    return (best_pos << 7) | best_k


def parse_and_check_slp(path):
    ins = outs = None
    gates = []
    with open(path, "r", encoding="utf-8") as f:
        for lineno, raw in enumerate(f, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("Inputs:"):
                ins = line.split()[1:]
            elif line.startswith("Outputs:"):
                outs = line.split()[1:]
            else:
                parts = line.split()
                if len(parts) != 4:
                    raise ValueError(f"{path}:{lineno}: malformed gate: {line}")
                op, out, a, b = parts
                if op not in ALLOWED_OPS:
                    raise ValueError(f"{path}:{lineno}: disallowed op {op!r}")
                gates.append((op, out, a, b))
    if ins is None or outs is None:
        raise ValueError(f"{path}: missing Inputs/Outputs header")

    gd = {w: 0 for w in ins}
    ad = {w: 0 for w in ins}
    used = set(outs)
    counts = {"AND": 0, "XOR": 0, "XNOR": 0}
    idx_map = {w: i for i, w in enumerate(ins)}
    g_idx = []

    for op, out, a, b in gates:
        if out in gd:
            raise ValueError(f"{path}: duplicate wire {out}")
        if a not in gd or b not in gd:
            raise ValueError(f"{path}: undefined operand in {op} {out} {a} {b}")
        counts[op] += 1
        gd[out] = max(gd[a], gd[b]) + 1
        ad[out] = max(ad[a], ad[b]) + (1 if op == "AND" else 0)
        idx_map[out] = len(idx_map)
        g_idx.append((op, idx_map[out], idx_map[a], idx_map[b]))

    for _, out, a, b in reversed(gates):
        if out in used:
            used.add(a)
            used.add(b)
    dead = sum(1 for _, out, _, _ in gates if out not in used)
    if dead != 0:
        raise ValueError(f"{path}: found {dead} dead gates")

    stats = {
        "inputs": len(ins),
        "outputs": len(outs),
        "and": counts["AND"],
        "xor": counts["XOR"],
        "xnor": counts["XNOR"],
        "total_gates": len(gates),
        "gate_depth": max((gd[o] for o in outs), default=0),
        "and_depth": max((ad[o] for o in outs), default=0),
    }
    return len(ins), [idx_map[o] for o in outs], g_idx, stats


def eval_batch(n_in, out_idx, g_idx, vecs):
    n = len(vecs)
    ones = (1 << n) - 1
    vals = [0] * (n_in + len(g_idx))
    for bit in range(n_in):
        acc = 0
        for k, v in enumerate(vecs):
            if (v >> bit) & 1:
                acc |= 1 << k
        vals[bit] = acc
    for op, oi, ai, bi in g_idx:
        va, vb = vals[ai], vals[bi]
        if op == "AND":
            vals[oi] = va & vb
        elif op == "XOR":
            vals[oi] = va ^ vb
        else:
            vals[oi] = (va ^ vb) ^ ones
    res = [0] * n
    for bit, oi in enumerate(out_idx):
        w = vals[oi]
        for k in range(n):
            if (w >> k) & 1:
                res[k] |= 1 << bit
    return res


def main():
    with open(os.path.join(ROOT, "circuits", "index.json"), "r", encoding="utf-8") as f:
        index = json.load(f)

    rng = random.Random(20261212)
    v8 = list(range(256))
    v16 = list(range(1 << 16))
    v24 = [rng.randrange(1 << 24) for _ in range(4096)]
    v40 = [rng.randrange(1 << 40) for _ in range(4096)]
    rm_cache = {}
    for m in (1, 3, 5):
        vecs = [0, (1 << (128 * m)) - 1]
        for msg in range(0, 256, 4):
            cw = ref_rm128_encode(msg)
            dup = 0
            for c in range(m):
                dup |= cw << (128 * c)
            err = 0
            for pos in rng.sample(range(128 * m), rng.randrange(0, 32 * m)):
                err ^= 1 << pos
            vecs.append(dup ^ err)
        while len(vecs) < 512:
            vecs.append(rng.getrandbits(128 * m))
        rm_cache[m] = (vecs, [ref_rm128_decode(v, m) for v in vecs])

    by_prim = {}
    for rec in index:
        rel = rec["file"]
        full = os.path.join(ROOT, rel)
        n_in, out_idx, g_idx, st = parse_and_check_slp(full)
        for key in ("inputs", "outputs", "and", "xor", "xnor", "total_gates", "gate_depth", "and_depth"):
            if st[key] != rec[key]:
                raise AssertionError(f"{rel}: stat mismatch on {key}")
        m_tag = TAG_RE.search(rel)
        if not m_tag or tuple(map(int, m_tag.groups())) != (st["and"], st["and_depth"], st["total_gates"], st["gate_depth"]):
            raise AssertionError(f"{rel}: filename tag mismatch")

        prim = rec["primitive"]
        if prim == "hqc_gf256_mul":
            vecs, exps = v16, [gf_mul(v & 0xFF, v >> 8) for v in v16]
        elif prim == "hqc_gf256_mac":
            vecs, exps = v24, [gf_mul(v & 0xFF, (v >> 8) & 0xFF) ^ (v >> 16) for v in v24]
        elif prim == "hqc_gf256_inv":
            vecs, exps = v8, [gf_inv(v) for v in v8]
        elif prim == "hqc_gf256_div":
            vecs, exps = v16, [gf_mul(v & 0xFF, gf_inv(v >> 8)) for v in v16]
        elif prim == "hqc_gf256_pow3":
            vecs, exps = v8, [gf_pow(v, 3) for v in v8]
        elif prim == "hqc_gf256_pow5":
            vecs, exps = v8, [gf_pow(v, 5) for v in v8]
        elif prim == "hqc_gf256_iszero":
            vecs, exps = v8, [1 if v == 0 else 0 for v in v8]
        elif prim == "hqc_rs_estrin_eval4":
            vecs = v40
            exps = [
                (v & 0xFF) ^ gf_mul((v >> 32) & 0xFF, ((v >> 8) & 0xFF) ^ gf_mul((v >> 32) & 0xFF, ((v >> 16) & 0xFF) ^ gf_mul((v >> 32) & 0xFF, (v >> 24) & 0xFF)))
                for v in v40
            ]
        elif prim == "hqc_rm128_encode":
            vecs, exps = v8, [ref_rm128_encode(v) for v in v8]
        else:
            mult = int(prim[-1])
            vecs, exps = rm_cache[mult]

        got = eval_batch(n_in, out_idx, g_idx, vecs)
        for i, (g, e) in enumerate(zip(got, exps)):
            if g != e:
                raise AssertionError(f"{rel}: vector {i} mismatch got=0x{g:x} exp=0x{e:x}")

        by_prim.setdefault(prim, []).append((rec["profile"], got))

        mut = list(g_idx)
        mop, oi, ai, bi = mut[-1]
        mut[-1] = ("XNOR" if mop == "XOR" else "XOR", oi, ai, bi)
        if eval_batch(n_in, out_idx, mut, vecs[:32]) == got[:32]:
            raise AssertionError(f"{rel}: negative mutation control failed")

        print(
            f"[PASS] {rec['name']:28s} | A={st['and']:5d} AD={st['and_depth']:3d} "
            f"G={st['total_gates']:5d} GD={st['gate_depth']:3d} | {len(vecs)}/{len(vecs)} EXACT + neg-ctrl OK"
        )

    for prim, outs_list in by_prim.items():
        if len(outs_list) == 2 and outs_list[0][1] != outs_list[1][1]:
            raise AssertionError(f"{prim}: min_and != min_ad output mismatch")
    print(f"\nALL {len(index)} NIST HQC PQC CIRCUITS VERIFIED 100% EXACT (0 NOT, 0 dead gates).")


if __name__ == "__main__":
    main()
