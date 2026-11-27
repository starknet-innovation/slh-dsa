#!/usr/bin/env python3
"""SHA-256 block counts of an SLH-DSA-SHA2-128s verification split at hypertree layer s.

lower half = PK.seed block + H_msg (4) + FORS + XMSS layers 0..s-1
upper half = PK.seed block + XMSS layers s..6

Signs random messages with OpenSSL, verifies each with the logic of ref_verify.py
(imported, so blocks are counted the same way), and writes vectors/split_stats.json.

Usage: split_stats.py [--keys 10] [--per-key 32] [--resign-pairs 10] [--resign 30]
"""
import argparse
import json
import os
import statistics
import subprocess
import sys
import tempfile
from concurrent.futures import ProcessPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ref_verify as rv  # noqa: E402

OPENSSL = "/opt/homebrew/bin/openssl"
SPLITS = (2, 3, 4)
BUDGETS = (1250, 1280, 1300, 1319)
H_MSG_BLOCKS = 4
SEED_BLOCK = 1


def phase_blocks(pk: bytes, msg: bytes, sig: bytes):
    """Returns (valid, fors_blocks, [blocks of layer 0..6]). Mirrors ref_verify.verify."""
    import hashlib

    n, k, a, d, hp, ln = rv.N, rv.K, rv.A, rv.D, rv.HP, rv.LEN
    seed, root = pk[:n], pk[n:]
    r = sig[:n]
    inner = hashlib.sha256(r + seed + root + b"\x00\x00" + msg).digest()
    digest = hashlib.sha256(r + seed + inner + bytes(4)).digest()[:30]
    md = int.from_bytes(digest[:21], "big")
    idx_tree = int.from_bytes(digest[21:28], "big") & ((1 << 54) - 1)
    idx_leaf = int.from_bytes(digest[28:30], "big") & 511
    indices = [(md >> (a * (k - 1 - i))) & 0xFFF for i in range(k)]

    rv.blocks = 0
    pos = n
    roots = b""
    for i in range(k):
        sk = sig[pos:pos + n]
        auth = sig[pos + n:pos + n * (a + 1)]
        pos += n * (a + 1)
        leaf_idx = (i << a) + indices[i]
        node = rv.thash(seed, rv.adrsc(0, idx_tree, rv.FORS_TREE, idx_leaf, 0, leaf_idx), sk)
        roots += rv.climb(seed, 0, idx_tree, rv.FORS_TREE, idx_leaf, node, leaf_idx, auth, a)
    node = rv.thash(seed, rv.adrsc(0, idx_tree, rv.FORS_ROOTS, idx_leaf, 0, 0), roots)
    fors = rv.blocks

    layers = []
    for layer in range(d):
        rv.blocks = 0
        wots_sig = sig[pos:pos + ln * n]
        auth = sig[pos + ln * n:pos + (ln + hp) * n]
        pos += (ln + hp) * n
        node = rv.wots_pk_from_sig(wots_sig, node, seed, layer, idx_tree, idx_leaf)
        node = rv.climb(seed, layer, idx_tree, rv.TREE, 0, node, idx_leaf, auth, hp)
        idx_leaf = idx_tree & 511
        idx_tree >>= hp
        layers.append(rv.blocks)
    return node == root, fors, layers


def sign_and_count(job):
    key_path, pub_path, msg_hex, out_path = job
    msg = bytes.fromhex(msg_hex)
    msg_path = out_path + ".msg"
    with open(msg_path, "wb") as f:
        f.write(msg)
    subprocess.run(
        [OPENSSL, "pkeyutl", "-sign", "-inkey", key_path, "-in", msg_path, "-out", out_path],
        check=True, capture_output=True,
    )
    sig = open(out_path, "rb").read()
    pk = open(pub_path, "rb").read()[-2 * rv.N:]
    os.remove(out_path)
    os.remove(msg_path)
    valid, fors, layers = phase_blocks(pk, msg, sig)
    total_via_ref = None
    rv.blocks = 0
    if rv.verify(pk, msg, sig):
        total_via_ref = rv.blocks
    return {"valid": valid, "fors": fors, "layers": layers, "ref_total": total_via_ref}


def halves(rec, s):
    lower = SEED_BLOCK + H_MSG_BLOCKS + rec["fors"] + sum(rec["layers"][:s])
    upper = SEED_BLOCK + sum(rec["layers"][s:])
    return lower, upper


def describe(values):
    values = sorted(values)
    p99 = values[min(len(values) - 1, int(round(0.99 * (len(values) - 1))))]
    return {
        "min": values[0],
        "mean": round(statistics.mean(values), 1),
        "max": values[-1],
        "stdev": round(statistics.pstdev(values), 1),
        "p99": p99,
    }


def frac(flags):
    flags = list(flags)
    return round(sum(flags) / len(flags), 4)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keys", type=int, default=10)
    ap.add_argument("--per-key", type=int, default=32)
    ap.add_argument("--resign-pairs", type=int, default=10)
    ap.add_argument("--resign", type=int, default=30)
    ap.add_argument("--workers", type=int, default=os.cpu_count())
    args = ap.parse_args()

    with tempfile.TemporaryDirectory() as tmp:
        keys = []
        for i in range(args.keys):
            key, pub = os.path.join(tmp, f"k{i}.pem"), os.path.join(tmp, f"k{i}.der")
            subprocess.run([OPENSSL, "genpkey", "-algorithm", "SLH-DSA-SHA2-128s", "-out", key],
                           check=True, capture_output=True)
            subprocess.run([OPENSSL, "pkey", "-in", key, "-pubout", "-outform", "DER", "-out", pub],
                           check=True, capture_output=True)
            keys.append((key, pub))

        jobs = []
        for ki, (key, pub) in enumerate(keys):
            for j in range(args.per_key):
                jobs.append((key, pub, os.urandom(32).hex(), os.path.join(tmp, f"s{ki}_{j}")))
        resign_jobs = []
        for p in range(args.resign_pairs):
            key, pub = keys[p % len(keys)]
            msg_hex = os.urandom(32).hex()
            for j in range(args.resign):
                resign_jobs.append((key, pub, msg_hex, os.path.join(tmp, f"r{p}_{j}")))

        with ProcessPoolExecutor(max_workers=args.workers) as pool:
            recs = list(pool.map(sign_and_count, jobs, chunksize=1))
            resign_recs = list(pool.map(sign_and_count, resign_jobs, chunksize=1))

    all_recs = recs + resign_recs
    invalid = sum(1 for r in all_recs if not r["valid"] or r["ref_total"] is None)
    mismatch = sum(
        1 for r in all_recs
        if r["ref_total"] is not None
        and r["ref_total"] != SEED_BLOCK + H_MSG_BLOCKS + r["fors"] + sum(r["layers"])
    )

    out = {
        "parameter_set": "SLH-DSA-SHA2-128s",
        "sample_size": len(recs),
        "keys": args.keys,
        "invalid_signatures": invalid,
        "phase_sum_differs_from_ref_verify": mismatch,
        "definition": {
            "lower": "1 seed block + 4 H_msg blocks + FORS + layers 0..s-1",
            "upper": "1 seed block + layers s..6",
            "note": "the seed block is counted in both halves, so lower+upper = total+1",
        },
        "total": describe([SEED_BLOCK + H_MSG_BLOCKS + r["fors"] + sum(r["layers"]) for r in recs]),
        "fors": describe([r["fors"] for r in recs]),
        "per_layer": describe([b for r in recs for b in r["layers"]]),
        "splits": {},
        "both_fit": {},
        "resign": {},
    }

    for s in SPLITS:
        lo = [halves(r, s)[0] for r in recs]
        up = [halves(r, s)[1] for r in recs]
        out["splits"][str(s)] = {
            "lower": {**describe(lo), "exceeds": {str(b): frac(v > b for v in lo) for b in BUDGETS}},
            "upper": {**describe(up), "exceeds": {str(b): frac(v > b for v in up) for b in BUDGETS}},
        }
    for b in BUDGETS:
        row = {}
        for s in SPLITS:
            row[f"s={s}"] = frac(max(halves(r, s)) <= b for r in recs)
        row["best_s"] = frac(any(max(halves(r, s)) <= b for s in SPLITS) for r in recs)
        out["both_fit"][str(b)] = row

    # Re-signing the same (key, message): per-attempt success at s=3, and with best s.
    per_pair = [resign_recs[i:i + args.resign] for i in range(0, len(resign_recs), args.resign)]
    for b in BUDGETS:
        ok3 = [max(halves(r, 3)) <= b for r in resign_recs]
        okb = [any(max(halves(r, s)) <= b for s in SPLITS) for r in resign_recs]
        pair_rates = [frac(max(halves(r, 3)) <= b for r in pair) for pair in per_pair]
        p3, pb = frac(ok3), frac(okb)
        out["resign"][str(b)] = {
            "attempts": len(resign_recs),
            "pairs": len(per_pair),
            "success_rate_s3": p3,
            "expected_signs_s3": round(1 / p3, 2) if p3 else None,
            "per_pair_rate_s3_min": min(pair_rates),
            "per_pair_rate_s3_max": max(pair_rates),
            "success_rate_best_s": pb,
            "expected_signs_best_s": round(1 / pb, 2) if pb else None,
        }

    dest = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "vectors", "split_stats.json")
    with open(dest, "w") as f:
        json.dump(out, f, indent=2)
        f.write("\n")
    json.dump(out, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
