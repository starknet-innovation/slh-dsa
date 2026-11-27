#!/usr/bin/env python3
"""Cut one SLH-DSA-SHA2-128s verification into chained segments for `src/split.cairo`.

Usage: segments.py PUB_DER MSG_HEX SIG_BIN [--cuts 1,3,5] --out DIR

MSG_HEX is the signed message as a felt (hex, at most 32 bytes); the signer signs its
32-byte big-endian encoding. Writes DIR/segmentN.json (entrypoint name, Cairo Serde
calldata, SHA-256 block count, checkpoint reached) and DIR/pk.json.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ref_verify as ref  # noqa: E402

N, K, A, D, HP, LEN = ref.N, ref.K, ref.A, ref.D, ref.HP, ref.LEN
LAYER_BYTES = (LEN + HP) * N
LOWER_FIXED_BYTES = N + K * (A + 1) * N


def hx(value: int) -> str:
    return hex(value)


def span(data: bytes):
    w = ref.words(data)
    return [hx(len(w))] + [hx(x) for x in w]


def checkpoint_felts(cp):
    return [hx(cp["layer"]), hx(cp["tree"]), hx(cp["leaf"])] + [hx(x) for x in cp["node"]]


def taken(fn):
    """Runs fn and returns (result, SHA-256 blocks it used)."""
    before = ref.blocks
    out = fn()
    return out, ref.blocks - before


def main():
    p = argparse.ArgumentParser()
    p.add_argument("pub_der")
    p.add_argument("msg_hex")
    p.add_argument("sig_bin")
    p.add_argument("--cuts", default="1,3,5")
    p.add_argument("--out", required=True)
    args = p.parse_args()

    pk = open(args.pub_der, "rb").read()[-2 * N:]
    sig = open(args.sig_bin, "rb").read()
    msg_int = int(args.msg_hex, 16)
    msg = msg_int.to_bytes(32, "big")
    cuts = [int(c) for c in args.cuts.split(",")]
    assert cuts == sorted(set(cuts)) and 0 <= cuts[0] and cuts[-1] < D, "cuts must rise and stay below 7"
    assert len(sig) == LOWER_FIXED_BYTES + D * LAYER_BYTES, "wrong signature length"
    seed, root = pk[:N], pk[N:]

    if not ref.verify(pk, msg, sig):
        sys.exit("signature does not verify")
    total = ref.blocks

    # Message hash and FORS, exactly as ref_verify.verify does.
    import hashlib
    ref.blocks = 0
    r = sig[:N]
    inner = hashlib.sha256(r + seed + root + b"\x00\x00" + msg).digest()
    digest = hashlib.sha256(r + seed + inner + bytes(4)).digest()[:30]
    md = int.from_bytes(digest[:21], "big")
    tree = int.from_bytes(digest[21:28], "big") & ((1 << 54) - 1)
    leaf = int.from_bytes(digest[28:30], "big") & 511
    indices = [(md >> (A * (K - 1 - i))) & 0xFFF for i in range(K)]
    pos = N
    roots = b""
    for i in range(K):
        sk = sig[pos:pos + N]
        auth = sig[pos + N:pos + N * (A + 1)]
        pos += N * (A + 1)
        leaf_idx = (i << A) + indices[i]
        node = ref.thash(seed, ref.adrsc(0, tree, ref.FORS_TREE, leaf, 0, leaf_idx), sk)
        roots += ref.climb(seed, 0, tree, ref.FORS_TREE, leaf, node, leaf_idx, auth, A)
    node = ref.thash(seed, ref.adrsc(0, tree, ref.FORS_ROOTS, leaf, 0, 0), roots)
    # 1 seed block + 4 H_msg blocks (hashed with hashlib above, so not counted by ref).
    fors_blocks = ref.blocks + 1 + 4

    def layer_step(layer, tree, leaf, node):
        off = LOWER_FIXED_BYTES + layer * LAYER_BYTES
        wots_sig = sig[off:off + LEN * N]
        auth = sig[off + LEN * N:off + LAYER_BYTES]
        node = ref.wots_pk_from_sig(wots_sig, node, seed, layer, tree, leaf)
        node = ref.climb(seed, layer, tree, ref.TREE, 0, node, leaf, auth, HP)
        return tree >> HP, tree & 511, node

    bounds = [0] + cuts + [D]
    pk_span = span(pk)
    os.makedirs(args.out, exist_ok=True)
    cp = {"layer": 0, "tree": tree, "leaf": leaf, "node": ref.words(node)}
    counts = []
    for n in range(len(bounds) - 1):
        start, until = bounds[n], bounds[n + 1]
        entry = dict(cp)

        def run():
            t, l, nd = entry["tree"], entry["leaf"], b"".join(x.to_bytes(4, "big") for x in entry["node"])
            for layer in range(start, until):
                t, l, nd = layer_step(layer, t, l, nd)
            return {"layer": until, "tree": t, "leaf": l, "node": ref.words(nd)}

        cp, used = taken(run)
        first, last = n == 0, until == D
        if first:
            used += fors_blocks
            name = "attest_lower"
            part = sig[:LOWER_FIXED_BYTES + until * LAYER_BYTES]
            calldata = pk_span + [hx(msg_int)] + span(part) + [hx(until)]
        else:
            used += 1  # each later segment recomputes the PK.seed block
            part = sig[LOWER_FIXED_BYTES + start * LAYER_BYTES:LOWER_FIXED_BYTES + until * LAYER_BYTES]
            calldata = pk_span + [hx(msg_int)] + checkpoint_felts(entry) + span(part)
            name = "attest_upper" if last else "attest_middle"
            if not last:
                calldata.append(hx(until))
        if last:
            assert cp["node"] == ref.words(root), "chain does not end at PK.root"
        counts.append(used)
        doc = {
            "selector_name": name,
            "calldata": calldata,
            "sha256_blocks": used,
            "layers": [start, until],
            "from_checkpoint": None if first else entry,
            # Inputs of split.cairo::checkpoint_key for the checkpoint this segment emits;
            # pk_hash is Poseidon over pk_words. Null for the last segment, which emits the
            # [pk_hash, msg] attestation instead.
            "checkpoint_key_inputs": None if last else {
                "pk_words": [hx(x) for x in ref.words(pk)], "msg": hx(msg_int),
                "layer": cp["layer"], "tree": hx(cp["tree"]), "leaf": cp["leaf"],
                "node": [hx(x) for x in cp["node"]],
            },
        }
        with open(os.path.join(args.out, f"segment{n + 1}.json"), "w") as f:
            json.dump(doc, f, indent=1)
    with open(os.path.join(args.out, "pk.json"), "w") as f:
        json.dump({"pk_words": [hx(x) for x in ref.words(pk)], "msg": hx(msg_int)}, f, indent=1)
    assert sum(counts) == total + len(counts) - 1, (counts, total)
    print(f"valid=True total_blocks={total} segment_blocks={counts} calldata_felts={[len(json.load(open(os.path.join(args.out, f'segment{i + 1}.json')))['calldata']) for i in range(len(counts))]}")


if __name__ == "__main__":
    main()
