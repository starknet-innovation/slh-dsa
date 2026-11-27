#!/bin/bash
# Proves segments 1..3 in turn and records each on Sepolia. Run from slh-dsa-snip36.
# Usage: chain.sh WASM_REPO SNCAST_ACCOUNT FIRST_SEGMENT
set -euo pipefail
export WASM_REPO="$1"; ACCOUNT="$2"; FIRST="${3:-1}"
export PATH="$HOME/.asdf/installs/scarb/2.22.0/bin:$HOME/.asdf/installs/starknet-foundry/0.65.0/bin:$PATH"
READ=https://sepolia.nodes.starknet.org/rpc/v0_10
SEND=https://starknet-sepolia.drpc.org
EXECUTOR=0x046cfd6c53282e71dc2cc93ebd5ae73c0e752385b67f2a20ffd333cf886ab13b
VERIFIER=0x02b4b8466e4c70238c3c75d82133fcb33ff4b0a3e0c58f65fb97a871a45787bd
E=driver/e2e
rpc() { curl -s -m 20 "$READ" -H 'Content-Type: application/json' -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}"; }
head_block() { rpc starknet_blockNumber '[]' | python3 -c "import sys,json;print(json.load(sys.stdin)['result'])"; }
block_hash() { rpc starknet_getBlockWithTxHashes "[{\"block_number\":$1}]" | python3 -c "import sys,json;print(json.load(sys.stdin)['result']['block_hash'])"; }
pause() { python3 -c "import time;time.sleep($1)"; }

MIN_BLOCK=$(cat $E/min_block 2>/dev/null || echo 0)
for n in $(seq "$FIRST" 3); do
  # Reference block: a few blocks behind the head, and not before the previous record.
  while :; do REF=$(( $(head_block) - 5 )); [ "$REF" -ge "$MIN_BLOCK" ] && break; pause 5; done
  RUN=$E/seg$n; mkdir -p $RUN
  node driver/build-input.mjs --network sepolia --segment $E/segments/segment$n.json --executor $EXECUTOR \
    --verifier $VERIFIER --nonce 0x0 --block-hash "$(block_hash $REF)" --out $RUN | tail -1
  START=$(date +%s)
  RUN_DIR=$RUN node driver/run.mjs --timeout-minutes 90 > $RUN/prove.log 2>&1 || { tail -5 $RUN/prove.log; exit 1; }
  grep -E 'steps:|Proof bytes' $RUN/prove.log | cut -c1-120
  echo "segment $n proved against block $REF in $(( $(date +%s) - START )) s"
  KEY=$(cd driver && node -e '
    const {poseidonHashMany}=require("@scure/starknet");
    const k=require("./e2e/segments/segment'$n'.json").checkpoint_key_inputs;
    const f=[poseidonHashMany(k.pk_words.map(BigInt)),k.msg,k.layer,k.tree,k.leaf,...k.node].map(BigInt);
    console.log("0x"+poseidonHashMany(f).toString(16))')
  # The proof's reference block must be at least 10 blocks old when it is submitted.
  while [ $(( $(head_block) - REF )) -lt 12 ]; do pause 5; done
  OUT=$(sncast --account "$ACCOUNT" invoke --url $SEND --contract-address $VERIFIER --function record_lower \
    --calldata $KEY --proof-file $RUN/proof.b64 --proof-facts-file $RUN/proof_facts.txt 2>&1 | grep -v -i private)
  TX=$(echo "$OUT" | grep -i -o 'transaction hash: 0x[0-9a-f]*' | grep -o '0x[0-9a-f]*' | head -1) || true
  [ -n "${TX:-}" ] || { echo "record $n failed: $(echo "$OUT" | tail -4)"; exit 1; }
  echo "record $n sent: $TX (key $KEY)"
  for i in $(seq 1 60); do
    R=$(rpc starknet_getTransactionReceipt "[\"$TX\"]" | python3 -c "
import sys,json
d=json.load(sys.stdin).get('result')
print('' if not d or 'block_number' not in d else str(d['block_number'])+' '+d['execution_status']+' '+str(int(d['actual_fee']['amount'],16)/1e18)+' '+d.get('revert_reason','')[:200])")
    [ -n "$R" ] && break; pause 5
  done
  echo "record $n receipt: block, status, fee STRK: $R"
  echo "$R" | grep -q SUCCEEDED || exit 1
  MIN_BLOCK=$(echo "$R" | cut -d' ' -f1); echo $MIN_BLOCK > $E/min_block
  echo "$n $TX $KEY $R" >> $E/records.txt
done
echo "chain complete"
