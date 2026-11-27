# Driver for the WASM prover

Runs one segment of the split verification through the browser prover in
`~/ws/snip-36-prover-wasm` (set `WASM_REPO` to use another checkout; it is only read).
Nothing here signs or sends a transaction, and `run.mjs` refuses to start if
`STARKNET_PRIVATE_KEY` is set.

Setup, once: `npm install` in this folder (pins match the prover repo's `package.json`).

One segment, from the `slh-dsa-snip36` folder:

```bash
# 1. Cut the signature (MSG_HEX is the signed felt, i.e. the intent hash)
python3 scripts/segments.py vectors/pub.der MSG_HEX vectors/sig.bin --cuts 1,3,5 --out driver/segments

# 2. Build the request. BLOCK_HASH: a mainnet block a few blocks behind the head that
#    already contains the contracts (and, for segments 2-4, the previous record).
node driver/build-input.mjs --segment driver/segments/segment1.json \
  --executor EXECUTOR --verifier VERIFIER --nonce 0x0 --block-hash BLOCK_HASH --out driver/runs/seg1

# 3. Check the trace size first, then prove
RUN_DIR=driver/runs/seg1 node driver/run.mjs --execution-only
RUN_DIR=driver/runs/seg1 node driver/run.mjs --timeout-minutes 90
```

`--execution-only` writes `execution.json`, `cairo-pie.zip` and
`execution_resources.json`, and prints steps and builtin counts. Every trace component
must stay under 2^20 rows (about 940 SHA-256 blocks for the bitwise builtin).

A full run also writes `proof.json`, `proof.bin`, `proof.b64` and `proof_facts.txt`.
The last two are the inputs of the record transaction:

```bash
sncast --account ACCOUNT invoke --network mainnet --contract-address VERIFIER \
  --function record_lower --calldata KEY \
  --proof-file driver/runs/seg1/proof.b64 --proof-facts-file driver/runs/seg1/proof_facts.txt
```

`KEY` is `checkpoint_key` of the checkpoint the segment reached (inputs are in
`segmentN.json` under `checkpoint_key_inputs`). The proof's base block must be at least
10 blocks old when the transaction is sent.
