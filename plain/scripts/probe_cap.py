#!/usr/bin/env python3
"""Locates the largest first part that one transaction can carry, without sending anything.

`verify_lower` accepts any message, so random messages with one fixed signature give
first parts of many sizes: cut at layer 3 for targets up to 1,170 blocks, at layer 4 above. For each target block count this script finds such a message
and asks the node for a fee estimate (SKIP_VALIDATE) of the call sent by SENDER.

Usage: probe_cap.py RPC_URL SENDER ACCOUNT PUB_DER SIG_BIN TARGET [TARGET ...]
"""
import json
import os
import secrets
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "scripts"))
import ref_verify as rv  # noqa: E402
import split_stats  # noqa: E402

VERIFY_LOWER = "0x1546ea8f808a2b3267e61b36253c5259ff8526f32df2ba1116a3c310f73d8d6"
PRIME = 2**251 + 17 * 2**192 + 1


def rpc(url, method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, body, {"content-type": "application/json"})
    return json.load(urllib.request.urlopen(req, timeout=180))


def main():
    url, sender, account, pub, sig_path = sys.argv[1:6]
    targets = sorted(int(t) for t in sys.argv[6:])
    pk = open(pub, "rb").read()[-32:]
    sig = open(sig_path, "rb").read()
    split_of = {t: 3 if t <= 1170 else 4 for t in targets}
    found = {}
    while len(found) < len(targets):
        msg = secrets.randbelow(PRIME)
        _, fors, layers = split_stats.phase_blocks(pk, msg.to_bytes(32, "big"), sig)
        for t in targets:
            blocks = 1 + 4 + fors + sum(layers[:split_of[t]])
            if t not in found and abs(blocks - t) <= 3:
                found[t] = (msg, blocks)
    nonce = rpc(url, "starknet_getNonce", ["latest", sender])["result"]
    zero = {"max_amount": "0x0", "max_price_per_unit": "0x0"}
    for t in targets:
        msg, blocks = found[t]
        split = split_of[t]
        lower = sig[:rv.N + rv.K * (rv.A + 1) * rv.N + split * (rv.LEN + rv.HP) * rv.N]
        words = [hex(w) for w in rv.words(lower)]
        inner = [hex(msg), hex(len(words))] + words + [hex(split)]
        tx = {
            "type": "INVOKE", "version": "0x3", "sender_address": sender,
            "calldata": ["0x1", account, VERIFY_LOWER, hex(len(inner))] + inner, "signature": [],
            "nonce": nonce, "resource_bounds": {"l1_gas": zero, "l2_gas": zero, "l1_data_gas": zero},
            "tip": "0x0", "paymaster_data": [], "account_deployment_data": [],
            "nonce_data_availability_mode": "L1", "fee_data_availability_mode": "L1",
        }
        out = rpc(url, "starknet_estimateFee", [[tx], ["SKIP_VALIDATE"], "latest"])
        if "result" in out:
            print(json.dumps({"sha256_blocks": blocks, "l2_gas": int(out["result"][0]["l2_gas_consumed"], 16)}))
        else:
            print(json.dumps({"sha256_blocks": blocks, "error": json.dumps(out["error"])[:400]}))


if __name__ == "__main__":
    main()
