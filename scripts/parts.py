#!/usr/bin/env python3
"""Cuts one signature into the calls of the plain account and checks they fit.

Usage: parts.py PUB_DER MSG_HEX SIG_BIN --tx-hash HEX --caller HEX
                --execute-before UNIX_SECONDS --refund FRI --out DIR [--budget 1250]

MSG_HEX is the signed message, `tx_message(chain, account, tx_hash, caller,
execute_before, refund)`; the caller, the expiry and the refund must be the signed ones. The split is chosen
before anything is sent: two parts cut at layer 3 if both stay within `--budget` SHA-256
blocks, otherwise three parts cut at layers 2 and 5. Exits with status 2 if neither
fits, in which case sign again: signing is randomised and gives other block counts.

Writes DIR/partN.json with the entry point, its calldata and its block count. The
segment logic is that of segments.py; this script only drops the public key,
which the account already stores, and passes the transaction hash, the caller, the
expiry and the refund to the last part.
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SEGMENTS = os.path.join(HERE, "segments.py")
PLANS = ("3", "2,5")
PK_FELTS = 9  # span length and eight words


def cut(pub, msg, sig, cuts):
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(
            [sys.executable, SEGMENTS, pub, msg, sig, "--cuts", cuts, "--out", tmp],
            check=True, capture_output=True,
        )
        count = len(cuts.split(",")) + 1
        return [json.load(open(os.path.join(tmp, f"segment{i + 1}.json"))) for i in range(count)]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("pub_der")
    p.add_argument("msg_hex")
    p.add_argument("sig_bin")
    p.add_argument("--tx-hash", required=True)
    p.add_argument("--caller", required=True, help="signed sender of the last part; 0x0 for anyone")
    p.add_argument("--execute-before", type=int, required=True)
    p.add_argument("--refund", type=int, required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--budget", type=int, default=1250)
    args = p.parse_args()
    assert 0 < args.execute_before < 2**64 and 0 <= args.refund < 2**256

    for cuts in PLANS:
        segments = cut(args.pub_der, args.msg_hex, args.sig_bin, cuts)
        blocks = [s["sha256_blocks"] for s in segments]
        fits = max(blocks) <= args.budget
        print(f"cuts {cuts}: blocks {blocks} {'fit' if fits else 'exceed'} the budget of {args.budget}")
        if fits:
            break
    else:
        sys.exit(2)

    os.makedirs(args.out, exist_ok=True)
    for n, segment in enumerate(segments):
        calldata = segment["calldata"][PK_FELTS:]
        assert int(calldata[0], 16) == int(args.msg_hex, 16)
        name = segment["selector_name"]
        if name == "verify_upper":
            # tx_hash, caller, execute_before and refund (u256: low, high) replace the message.
            calldata[:1] = [
                hex(int(args.tx_hash, 16)), hex(int(args.caller, 16)), hex(args.execute_before),
                hex(args.refund % 2**128), hex(args.refund >> 128),
            ]
        doc = {
            "function": name, "calldata": calldata, "sha256_blocks": segment["sha256_blocks"],
            "layers": segment["layers"],
        }
        with open(os.path.join(args.out, f"part{n + 1}.json"), "w") as f:
            json.dump(doc, f, indent=1)
    print(f"wrote {len(segments)} parts to {args.out}")


if __name__ == "__main__":
    main()
