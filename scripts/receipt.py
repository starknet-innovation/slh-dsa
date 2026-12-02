#!/usr/bin/env python3
"""Waits for a transaction receipt and prints status, block, gas and fee as JSON.

Usage: receipt.py RPC_URL TX_HASH
"""
import json
import sys
import time
import urllib.request


def rpc(url, method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, body, {"content-type": "application/json"})
    return json.load(urllib.request.urlopen(req, timeout=30))


def main():
    url, tx = sys.argv[1], sys.argv[2]
    for _ in range(90):
        try:
            out = rpc(url, "starknet_getTransactionReceipt", [tx])
        except Exception as e:  # transient node errors
            out = {"error": str(e)}
        r = out.get("result")
        if r and r.get("block_number") is not None:
            res = r["execution_resources"]
            print(json.dumps({
                "tx": tx, "status": r["execution_status"], "finality": r["finality_status"],
                "block": r["block_number"], "l2_gas": res["l2_gas"], "l1_gas": res["l1_gas"],
                "l1_data_gas": res["l1_data_gas"], "fee_strk": int(r["actual_fee"]["amount"], 16) / 1e18,
                "revert_reason": r.get("revert_reason"),
            }))
            return
        time.sleep(4)
    sys.exit("no receipt: " + json.dumps(out)[:300])


if __name__ == "__main__":
    main()
