#!/usr/bin/env python3
"""Estimates the fee of one call sent by an account, without a signature (SKIP_VALIDATE).

Usage: estimate.py RPC_URL SENDER TO FUNCTION_SELECTOR_HEX CALLDATA_JSON
CALLDATA_JSON is a file holding either a list of felts or an object with a "calldata" list.
Sends nothing.
"""
import json
import sys
import urllib.request


def rpc(url, method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, body, {"content-type": "application/json"})
    return json.load(urllib.request.urlopen(req, timeout=120))


def main():
    url, sender, to, selector, path = sys.argv[1:6]
    doc = json.load(open(path))
    inner = doc["calldata"] if isinstance(doc, dict) else doc
    nonce = rpc(url, "starknet_getNonce", ["latest", sender])["result"]
    zero = {"max_amount": "0x0", "max_price_per_unit": "0x0"}
    tx = {
        "type": "INVOKE", "version": "0x3", "sender_address": sender,
        "calldata": ["0x1", to, selector, hex(len(inner))] + inner, "signature": [], "nonce": nonce,
        "resource_bounds": {"l1_gas": zero, "l2_gas": zero, "l1_data_gas": zero}, "tip": "0x0",
        "paymaster_data": [], "account_deployment_data": [],
        "nonce_data_availability_mode": "L1", "fee_data_availability_mode": "L1",
    }
    out = rpc(url, "starknet_estimateFee", [[tx], ["SKIP_VALIDATE"], "latest"])
    if "result" not in out:
        print(json.dumps(out)[:1500])
        sys.exit(1)
    e = out["result"][0]
    print(json.dumps({
        "l2_gas": int(e["l2_gas_consumed"], 16), "l1_data_gas": int(e["l1_data_gas_consumed"], 16),
        "l1_gas": int(e["l1_gas_consumed"], 16), "l2_gas_price": int(e["l2_gas_price"], 16),
        "fee_strk": int(e["overall_fee"], 16) / 1e18,
    }))


if __name__ == "__main__":
    main()
